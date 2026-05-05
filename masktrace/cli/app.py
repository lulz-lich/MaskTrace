from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from masktrace.correlation.engine import correlate_assessment
from masktrace.importers.loader import load_exposures, load_identities, load_repositories, load_technologies
from masktrace.reports.artifacts import build_summary_payload, render_dot_graph, render_findings_csv
from masktrace.reports.render import render_html_report, render_markdown_report
from masktrace.reports.summary import exposure_posture, graph_density, severity_counts

app = typer.Typer(
    help=(
        "MaskTrace maps authorized, imported identity exposure data into an "
        "assessment graph and report."
    ),
    no_args_is_help=True,
)

BANNER = r"""
 __  __           _    _____
|  \/  | __ _ ___| | _|_   _| __ __ _  ___ ___
| |\/| |/ _` / __| |/ / | || '__/ _` |/ __/ _ \
| |  | | (_| \__ \   <  | || | | (_| | (_|  __/
|_|  |_|\__,_|___/_|\_\ |_||_|  \__,_|\___\___|
"""


def _default_dataset_path(filename: str) -> Path:
    return Path(__file__).resolve().parents[2] / "datasets" / "synthetic" / filename


def _write_outputs(result, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    graph_path = out_dir / "graph.json"
    graph_dot_path = out_dir / "graph.dot"
    summary_path = out_dir / "summary.json"
    findings_json_path = out_dir / "findings.json"
    findings_csv_path = out_dir / "findings.csv"
    markdown_path = out_dir / "report.md"
    html_path = out_dir / "report.html"

    graph_path.write_text(result.graph.model_dump_json(indent=2), encoding="utf-8")
    graph_dot_path.write_text(render_dot_graph(result), encoding="utf-8")
    summary_path.write_text(json.dumps(build_summary_payload(result), indent=2), encoding="utf-8")
    findings_json_path.write_text(
        json.dumps([finding.model_dump() for finding in result.findings], indent=2),
        encoding="utf-8",
    )
    findings_csv_path.write_text(render_findings_csv(result), encoding="utf-8")
    markdown_path.write_text(render_markdown_report(result), encoding="utf-8")
    html_path.write_text(render_html_report(result), encoding="utf-8")

    typer.secho(f"[+] graph      {graph_path}", fg=typer.colors.GREEN)
    typer.secho(f"[+] dot        {graph_dot_path}", fg=typer.colors.GREEN)
    typer.secho(f"[+] summary    {summary_path}", fg=typer.colors.GREEN)
    typer.secho(f"[+] findings   {findings_json_path}", fg=typer.colors.GREEN)
    typer.secho(f"[+] csv        {findings_csv_path}", fg=typer.colors.GREEN)
    typer.secho(f"[+] markdown   {markdown_path}", fg=typer.colors.GREEN)
    typer.secho(f"[+] html       {html_path}", fg=typer.colors.GREEN)


def _print_banner() -> None:
    typer.secho(BANNER, fg=typer.colors.BRIGHT_GREEN)
    typer.secho("authorized identity exposure mapping | no scraping | imported data only", fg=typer.colors.CYAN)


def _print_result_summary(result) -> None:
    counts = severity_counts(result)
    typer.echo("")
    typer.secho("[mission telemetry]", fg=typer.colors.BRIGHT_GREEN, bold=True)
    typer.echo(f"  identities     : {len(result.identities)}")
    typer.echo(f"  repositories   : {len(result.repositories)}")
    typer.echo(f"  graph          : {len(result.graph.nodes)} nodes / {len(result.graph.edges)} edges")
    typer.echo(f"  graph density  : {graph_density(result)}")
    typer.echo(f"  posture        : {exposure_posture(result)}")
    typer.echo(
        "  findings       : "
        f"H={counts['high']} M={counts['medium']} L={counts['low']} I={counts['info']}"
    )


@app.command()
def analyze(
    identities: Annotated[
        Path,
        typer.Option(
            "--identities",
            "-i",
            exists=True,
            readable=True,
            help="CSV or JSON identity import.",
        ),
    ],
    repositories: Annotated[
        Path | None,
        typer.Option("--repositories", "-r", exists=True, readable=True, help="JSON repository import."),
    ] = None,
    technologies: Annotated[
        Path | None,
        typer.Option("--technologies", "-t", exists=True, readable=True, help="JSON technology import."),
    ] = None,
    exposures: Annotated[
        Path | None,
        typer.Option("--exposures", "-e", exists=True, readable=True, help="JSON exposure import."),
    ] = None,
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", "-o", file_okay=False, help="Directory for graph and reports."),
    ] = Path("examples/output"),
    ack_authorized: Annotated[
        bool,
        typer.Option(
            "--ack-authorized",
            help="Confirm this assessment uses authorized imported data only.",
        ),
    ] = False,
) -> None:
    """Analyze authorized local imports and generate graph/report outputs."""

    _print_banner()
    if not ack_authorized:
        typer.secho(
            "Refusing to analyze non-demo data without --ack-authorized.",
            fg=typer.colors.RED,
        )
        raise typer.Exit(2)

    result = correlate_assessment(
        identities=load_identities(identities),
        repositories=load_repositories(repositories) if repositories else [],
        technologies=load_technologies(technologies) if technologies else [],
        exposures=load_exposures(exposures) if exposures else [],
    )
    _write_outputs(result, out_dir)
    _print_result_summary(result)


@app.command()
def demo(
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", "-o", file_okay=False, help="Directory for graph and reports."),
    ] = Path("examples/output"),
) -> None:
    """Run MaskTrace against the bundled synthetic dataset."""

    _print_banner()
    result = correlate_assessment(
        identities=load_identities(_default_dataset_path("identities.csv")),
        repositories=load_repositories(_default_dataset_path("repositories.json")),
        technologies=load_technologies(_default_dataset_path("technologies.json")),
        exposures=load_exposures(_default_dataset_path("exposures.json")),
    )
    _write_outputs(result, out_dir)
    _print_result_summary(result)
    typer.secho("Demo complete. Dataset is synthetic and intentionally safe.", fg=typer.colors.CYAN)


@app.command()
def validate(
    identities: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, help="CSV or JSON identity import to validate."),
    ],
) -> None:
    """Validate and summarize an identity import without correlation."""

    loaded = load_identities(identities)
    departments = sorted({identity.department for identity in loaded if identity.department})
    typer.echo(f"Loaded {len(loaded)} identities.")
    typer.echo(f"Departments: {', '.join(departments) if departments else 'none'}")


@app.command()
def schemas(
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", "-o", file_okay=False, help="Directory for JSON Schemas."),
    ] = Path("docs/schemas"),
) -> None:
    """Write JSON Schemas for supported import and export models."""

    from masktrace.models import AssessmentResult, ExposureReference, Identity, Repository, Technology

    out_dir.mkdir(parents=True, exist_ok=True)
    models = [Identity, Repository, Technology, ExposureReference, AssessmentResult]
    for model in models:
        path = out_dir / f"{model.__name__}.schema.json"
        path.write_text(json.dumps(model.model_json_schema(), indent=2), encoding="utf-8")
        typer.secho(f"[+] schema     {path}", fg=typer.colors.GREEN)


if __name__ == "__main__":
    app()

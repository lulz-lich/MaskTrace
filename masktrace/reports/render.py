from __future__ import annotations

from importlib.resources import files

from jinja2 import Environment, FileSystemLoader, select_autoescape

from masktrace.models.entities import AssessmentResult
from masktrace.reports.summary import exposure_posture, graph_density, severity_counts, top_technologies


def _environment() -> Environment:
    template_dir = files("masktrace.reports").joinpath("templates")
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml")),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_markdown_report(result: AssessmentResult) -> str:
    template = _environment().get_template("report.md.j2")
    return template.render(
        result=result,
        severity_counts=severity_counts(result),
        top_technologies=top_technologies(result),
        graph_density=graph_density(result),
        exposure_posture=exposure_posture(result),
    )


def render_html_report(result: AssessmentResult) -> str:
    template = _environment().get_template("report.html.j2")
    return template.render(
        result=result,
        severity_counts=severity_counts(result),
        top_technologies=top_technologies(result),
        graph_density=graph_density(result),
        exposure_posture=exposure_posture(result),
    )

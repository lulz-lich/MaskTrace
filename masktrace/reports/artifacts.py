from __future__ import annotations

import csv
import io

from masktrace.models.entities import AssessmentResult
from masktrace.reports.summary import exposure_posture, graph_density, severity_counts, top_technologies


def build_summary_payload(result: AssessmentResult) -> dict[str, object]:
    return {
        "generated_at": result.generated_at.isoformat(),
        "posture": exposure_posture(result),
        "counts": {
            "identities": len(result.identities),
            "repositories": len(result.repositories),
            "technologies": len(result.technologies),
            "exposures": len(result.exposures),
            "findings": len(result.findings),
            "graph_nodes": len(result.graph.nodes),
            "graph_edges": len(result.graph.edges),
        },
        "severity": severity_counts(result),
        "graph_density": graph_density(result),
        "top_technologies": [
            {"name": technology, "count": count} for technology, count in top_technologies(result)
        ],
    }


def render_findings_csv(result: AssessmentResult) -> str:
    handle = io.StringIO()
    writer = csv.DictWriter(
        handle,
        fieldnames=[
            "id",
            "severity",
            "risk_score",
            "confidence",
            "type",
            "title",
            "identity",
            "repository",
            "tags",
            "evidence",
            "recommendation",
        ],
    )
    writer.writeheader()
    for finding in result.findings:
        writer.writerow(
            {
                "id": finding.id,
                "severity": finding.severity,
                "risk_score": finding.risk_score,
                "confidence": f"{finding.confidence:.2f}",
                "type": finding.finding_type,
                "title": finding.title,
                "identity": finding.identity_id or "",
                "repository": finding.repository or "",
                "tags": "|".join(finding.tags),
                "evidence": " | ".join(finding.evidence),
                "recommendation": finding.recommendation,
            }
        )
    return handle.getvalue()


def render_dot_graph(result: AssessmentResult) -> str:
    lines = ["digraph masktrace {", '  graph [rankdir="LR", bgcolor="#070b0d"];']
    lines.append('  node [shape=box, style="rounded,filled", color="#244144", fontcolor="#e8fff8"];')
    lines.append('  edge [color="#57ffc2", fontcolor="#8ca3a0"];')
    for node in result.graph.nodes:
        fill = {
            "identity": "#0d2b24",
            "repository": "#102338",
            "technology": "#231f10",
            "exposure": "#32161c",
            "finding": "#201737",
        }.get(node.type, "#111b1e")
        lines.append(f'  "{_escape(node.id)}" [label="{_escape(node.label)}", fillcolor="{fill}"];')
    for edge in result.graph.edges:
        lines.append(
            f'  "{_escape(edge.source)}" -> "{_escape(edge.target)}" '
            f'[label="{_escape(edge.relationship)}"];'
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


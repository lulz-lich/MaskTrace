from __future__ import annotations

from masktrace.models.entities import (
    CorrelationFinding,
    ExposureReference,
    GraphDocument,
    GraphEdge,
    GraphNode,
    Identity,
    Repository,
    Technology,
)


def build_graph(
    identities: list[Identity],
    repositories: list[Repository],
    technologies: list[Technology],
    exposures: list[ExposureReference],
    findings: list[CorrelationFinding],
) -> GraphDocument:
    graph = GraphDocument()
    seen_nodes: set[str] = set()
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(node: GraphNode) -> None:
        if node.id in seen_nodes:
            return
        seen_nodes.add(node.id)
        graph.nodes.append(node)

    def add_edge(edge: GraphEdge) -> None:
        key = (edge.source, edge.target, edge.relationship)
        if key in seen_edges:
            return
        seen_edges.add(key)
        graph.edges.append(edge)

    for identity in identities:
        add_node(
            GraphNode(
                id=f"identity:{identity.id}",
                label=identity.full_name,
                type="identity",
                properties={
                    "email": identity.email,
                    "username": identity.username,
                    "department": identity.department,
                    "profiles": [f"{p.platform}:{p.reference}" for p in identity.profiles],
                },
            )
        )

    for repo in repositories:
        add_node(
            GraphNode(
                id=f"repository:{repo.name}",
                label=repo.name,
                type="repository",
                properties={
                    "owner": repo.owner,
                    "description": repo.description,
                    "technologies": repo.technologies,
                },
            )
        )
        for contributor in repo.contributors:
            target_id = _identity_node_for_reference(contributor, identities)
            if target_id:
                add_edge(GraphEdge(source=target_id, target=f"repository:{repo.name}", relationship="contributes-to"))

        for tech in repo.technologies:
            add_edge(
                GraphEdge(
                    source=f"repository:{repo.name}",
                    target=f"technology:{tech}",
                    relationship="uses",
                )
            )

    for technology in technologies:
        add_node(
            GraphNode(
                id=f"technology:{technology.name}",
                label=technology.name,
                type="technology",
                properties={"category": technology.category, "risk_note": technology.risk_note},
            )
        )

    for exposure in exposures:
        exposure_id = f"exposure:{exposure.id}"
        add_node(
            GraphNode(
                id=exposure_id,
                label=exposure.kind,
                type="exposure",
                properties={
                    "value": exposure.value,
                    "severity": exposure.severity,
                    "source": exposure.source,
                    "note": exposure.note,
                },
            )
        )
        if exposure.identity_ref:
            add_edge(
                GraphEdge(
                    source=f"identity:{exposure.identity_ref}",
                    target=exposure_id,
                    relationship="has-exposure",
                )
            )
        if exposure.repository_ref:
            add_edge(
                GraphEdge(
                    source=f"repository:{exposure.repository_ref}",
                    target=exposure_id,
                    relationship="has-exposure",
                )
            )

    for index, finding in enumerate(findings, start=1):
        finding_key = finding.id or f"MT-{index:03d}"
        finding_id = f"finding:{finding_key}"
        add_node(
            GraphNode(
                id=finding_id,
                label=finding.title,
                type="finding",
                properties={
                    "id": finding_key,
                    "finding_type": finding.finding_type,
                    "severity": finding.severity,
                    "risk_score": finding.risk_score,
                    "confidence": finding.confidence,
                    "tags": finding.tags,
                    "recommendation": finding.recommendation,
                },
            )
        )
        if finding.identity_id:
            add_edge(GraphEdge(source=f"identity:{finding.identity_id}", target=finding_id, relationship="raises"))
        if finding.repository:
            add_edge(GraphEdge(source=f"repository:{finding.repository}", target=finding_id, relationship="raises"))

    return graph


def _identity_node_for_reference(reference: str, identities: list[Identity]) -> str | None:
    for identity in identities:
        aliases = {identity.id, identity.email, identity.username}
        aliases.update(profile.reference for profile in identity.profiles)
        if reference in aliases:
            return f"identity:{identity.id}"
    return None

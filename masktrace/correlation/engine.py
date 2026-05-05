from __future__ import annotations

from masktrace.correlation.patterns import detect_naming_patterns
from masktrace.correlation.risk import calculate_risk_score, confidence_for_type
from masktrace.graph.builder import build_graph
from masktrace.models.entities import (
    AssessmentResult,
    CorrelationFinding,
    ExposureReference,
    Identity,
    Repository,
    Technology,
)


def correlate_assessment(
    identities: list[Identity],
    repositories: list[Repository],
    technologies: list[Technology],
    exposures: list[ExposureReference],
) -> AssessmentResult:
    naming_patterns = detect_naming_patterns(identities)
    findings = _finalize_findings(
        _find_pattern_risks(naming_patterns)
        + _find_repository_identity_links(identities, repositories)
        + _find_exposure_risks(exposures)
        + _find_technology_risks(repositories, technologies)
    )
    graph = build_graph(identities, repositories, technologies, exposures, findings)

    return AssessmentResult(
        identities=identities,
        repositories=repositories,
        technologies=technologies,
        exposures=exposures,
        naming_patterns=naming_patterns,
        findings=findings,
        graph=graph,
    )


def _finalize_findings(findings: list[CorrelationFinding]) -> list[CorrelationFinding]:
    for index, finding in enumerate(findings, start=1):
        finding.id = f"MT-{index:03d}"
        finding.risk_score = calculate_risk_score(finding)
        finding.confidence = confidence_for_type(finding.finding_type)
        if not finding.tags:
            finding.tags = _default_tags(finding)
    return sorted(findings, key=lambda item: (item.risk_score, item.id), reverse=True)


def _default_tags(finding: CorrelationFinding) -> list[str]:
    tags = [finding.finding_type.split(":", 1)[0], finding.severity]
    if finding.identity_id:
        tags.append("identity")
    if finding.repository:
        tags.append("repository")
    return sorted(set(tags))


def _find_pattern_risks(patterns: dict[str, list[str]]) -> list[CorrelationFinding]:
    findings: list[CorrelationFinding] = []
    for pattern, identity_ids in patterns.items():
        if len(identity_ids) < 2:
            continue
        findings.append(
            CorrelationFinding(
                finding_type="naming-pattern",
                title=f"Reusable naming pattern detected: {pattern}",
                severity="medium",
                evidence=[f"{len(identity_ids)} identities match {pattern}"],
                recommendation=(
                    "Treat predictable account names as an exposure signal; combine with MFA, "
                    "monitoring, and non-public account inventories."
                ),
                tags=["identity", "pattern", "predictability"],
            )
        )
    return findings


def _identity_aliases(identity: Identity) -> set[str]:
    aliases = {identity.id}
    if identity.email:
        aliases.add(identity.email)
        aliases.add(identity.email.split("@", 1)[0])
    if identity.username:
        aliases.add(identity.username)
    aliases.update(profile.reference for profile in identity.profiles)
    return {alias for alias in aliases if alias}


def _find_repository_identity_links(
    identities: list[Identity], repositories: list[Repository]
) -> list[CorrelationFinding]:
    findings: list[CorrelationFinding] = []
    identity_lookup = {alias: identity for identity in identities for alias in _identity_aliases(identity)}

    for repo in repositories:
        matched = sorted({identity_lookup[item].id for item in repo.contributors if item in identity_lookup})
        if not matched:
            continue
        findings.append(
            CorrelationFinding(
                finding_type="repository-correlation",
                title=f"Repository contributor names map to imported identities: {repo.name}",
                severity="low",
                repository=repo.name,
                evidence=[f"Matched identities: {', '.join(matched)}"],
                recommendation=(
                    "Review repository metadata for unnecessary identity hints and keep public "
                    "contributor conventions aligned with assessment policy."
                ),
                tags=["repository", "identity", "metadata"],
            )
        )
    return findings


def _find_exposure_risks(exposures: list[ExposureReference]) -> list[CorrelationFinding]:
    findings: list[CorrelationFinding] = []
    for exposure in exposures:
        findings.append(
            CorrelationFinding(
                finding_type=f"exposure:{exposure.kind}",
                title=f"Imported exposure reference: {exposure.kind}",
                severity=exposure.severity,
                identity_id=exposure.identity_ref,
                repository=exposure.repository_ref,
                evidence=[exposure.value, exposure.note or "Imported authorized exposure reference."],
                recommendation=(
                    "Validate business need, reduce unnecessary public detail, and ensure detection "
                    "coverage for the exposed context."
                ),
                tags=["exposure", exposure.kind],
            )
        )
    return findings


def _find_technology_risks(
    repositories: list[Repository], technologies: list[Technology]
) -> list[CorrelationFinding]:
    technology_notes = {technology.name: technology.risk_note for technology in technologies}
    findings: list[CorrelationFinding] = []

    for repo in repositories:
        for tech in repo.technologies:
            note = technology_notes.get(tech)
            if not note:
                continue
            findings.append(
                CorrelationFinding(
                    finding_type="technology-exposure",
                    title=f"Technology exposure noted: {tech}",
                    severity="info",
                    repository=repo.name,
                    evidence=[f"{repo.name} references {tech}", note],
                    recommendation=(
                        "Use imported technology hints to prioritize defensive validation, patch "
                        "review, and credential exposure checks."
                    ),
                    tags=["technology", "repository"],
                )
            )
    return findings

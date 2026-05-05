from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from masktrace.models.normalize import normalize_email, normalize_name, normalize_token

Severity = Literal["info", "low", "medium", "high"]


class ProfileReference(BaseModel):
    platform: str
    reference: str

    @field_validator("platform", "reference")
    @classmethod
    def normalize_profile_fields(cls, value: str) -> str:
        return normalize_token(value)


class Identity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    full_name: str
    email: str | None = None
    username: str | None = None
    department: str | None = None
    profiles: list[ProfileReference] = Field(default_factory=list)

    @field_validator("id", "username", "department", mode="before")
    @classmethod
    def normalize_optional_tokens(cls, value: str | None) -> str | None:
        return normalize_token(value) if value else value

    @field_validator("full_name", mode="before")
    @classmethod
    def normalize_full_name(cls, value: str) -> str:
        return normalize_name(value)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email_field(cls, value: str | None) -> str | None:
        return normalize_email(value) if value else value


class Repository(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    owner: str
    description: str | None = None
    technologies: list[str] = Field(default_factory=list)
    contributors: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)

    @field_validator("name", "owner", mode="before")
    @classmethod
    def normalize_repo_tokens(cls, value: str) -> str:
        return normalize_token(value)

    @field_validator("technologies", "contributors", "references", mode="before")
    @classmethod
    def normalize_lists(cls, value: list[str] | None) -> list[str]:
        if not value:
            return []
        return [normalize_token(item) for item in value if normalize_token(item)]


class Technology(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    category: str = "unknown"
    risk_note: str | None = None

    @field_validator("name", "category", mode="before")
    @classmethod
    def normalize_technology_tokens(cls, value: str) -> str:
        return normalize_token(value)


class ExposureReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    identity_ref: str | None = None
    repository_ref: str | None = None
    kind: str
    value: str
    source: str = "imported"
    severity: Severity = "low"
    note: str | None = None

    @field_validator("id", "identity_ref", "repository_ref", "kind", "source", mode="before")
    @classmethod
    def normalize_exposure_tokens(cls, value: str | None) -> str | None:
        return normalize_token(value) if value else value

    @field_validator("value", mode="before")
    @classmethod
    def normalize_value(cls, value: str) -> str:
        return value.strip()


class CorrelationFinding(BaseModel):
    id: str = ""
    finding_type: str
    title: str
    severity: Severity
    risk_score: int = 0
    confidence: float = 0.75
    identity_id: str | None = None
    repository: str | None = None
    evidence: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    recommendation: str


class GraphNode(BaseModel):
    id: str
    label: str
    type: str
    properties: dict[str, str | int | float | bool | list[str] | None] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relationship: str
    properties: dict[str, str | int | float | bool | list[str] | None] = Field(default_factory=dict)


class GraphDocument(BaseModel):
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class AssessmentResult(BaseModel):
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    identities: list[Identity]
    repositories: list[Repository]
    technologies: list[Technology]
    exposures: list[ExposureReference]
    naming_patterns: dict[str, list[str]]
    findings: list[CorrelationFinding]
    graph: GraphDocument

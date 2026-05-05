from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

from masktrace.models.entities import ExposureReference, Identity, ProfileReference, Repository, Technology

ModelT = TypeVar("ModelT", bound=BaseModel)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_model_list(path: Path, model: type[ModelT]) -> list[ModelT]:
    raw = _read_json(path)
    if not isinstance(raw, list):
        raise ValueError(f"{path} must contain a JSON array.")
    return [model.model_validate(item) for item in raw]


def _parse_profiles(value: str | None) -> list[ProfileReference]:
    if not value:
        return []

    profiles: list[ProfileReference] = []
    for item in value.split("|"):
        if not item.strip():
            continue
        if ":" in item:
            platform, reference = item.split(":", 1)
        else:
            platform, reference = "profile", item
        profiles.append(ProfileReference(platform=platform, reference=reference))
    return profiles


def load_identities(path: Path) -> list[Identity]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        return _load_model_list(path, Identity)
    if suffix != ".csv":
        raise ValueError("Identity imports must be CSV or JSON.")

    identities: list[Identity] = []
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            identities.append(
                Identity(
                    id=row.get("id") or row.get("email") or row.get("username") or row["full_name"],
                    full_name=row["full_name"],
                    email=row.get("email") or None,
                    username=row.get("username") or None,
                    department=row.get("department") or None,
                    profiles=_parse_profiles(row.get("profiles")),
                )
            )
    return identities


def load_repositories(path: Path) -> list[Repository]:
    return _load_model_list(path, Repository)


def load_technologies(path: Path) -> list[Technology]:
    return _load_model_list(path, Technology)


def load_exposures(path: Path) -> list[ExposureReference]:
    return _load_model_list(path, ExposureReference)


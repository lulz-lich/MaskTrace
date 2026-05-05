from __future__ import annotations

import re
import unicodedata


def normalize_name(value: str) -> str:
    cleaned = " ".join(value.strip().split())
    return cleaned.title()


def normalize_email(value: str) -> str:
    return value.strip().lower()


def normalize_token(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", str(value)).strip().lower()
    normalized = re.sub(r"\s+", "-", normalized)
    normalized = re.sub(r"[^a-z0-9@._:/|+-]", "", normalized)
    return normalized


def name_parts(full_name: str) -> tuple[str, str]:
    parts = [part for part in normalize_name(full_name).lower().split() if part]
    if not parts:
        return "", ""
    return parts[0], parts[-1]


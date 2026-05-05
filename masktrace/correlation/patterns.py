from __future__ import annotations

from collections import defaultdict

from masktrace.models.entities import Identity
from masktrace.models.normalize import name_parts


def detect_naming_patterns(identities: list[Identity]) -> dict[str, list[str]]:
    patterns: dict[str, list[str]] = defaultdict(list)

    for identity in identities:
        first, last = name_parts(identity.full_name)
        candidates = {
            "email:first.last": f"{first}.{last}" if first and last else "",
            "email:first_initial_last": f"{first[:1]}{last}" if first and last else "",
            "username:first.last": f"{first}.{last}" if first and last else "",
            "username:first_initial_last": f"{first[:1]}{last}" if first and last else "",
            "username:department-first": (
                f"{identity.department}-{first}" if identity.department and first else ""
            ),
        }

        email_local = identity.email.split("@", 1)[0] if identity.email else ""
        for label, expected in candidates.items():
            observed = email_local if label.startswith("email:") else identity.username
            if expected and observed == expected:
                patterns[label].append(identity.id)

    return dict(sorted(patterns.items()))


# Data Model

MaskTrace accepts local CSV/JSON files supplied for an authorized assessment.
The MVP does not scrape or query external platforms.

## Identity

```json
{
  "id": "id-alex-chen",
  "full_name": "Alex Chen",
  "email": "alex.chen@example.test",
  "username": "alex.chen",
  "department": "platform",
  "profiles": [
    { "platform": "github", "reference": "alex-chen" }
  ]
}
```

CSV identity imports use:

```csv
id,full_name,email,username,department,profiles
```

The `profiles` column supports pipe-separated `platform:reference` values.

## Repository

```json
{
  "name": "identity-playbook-demo",
  "owner": "example-corp",
  "description": "Synthetic onboarding automation repository.",
  "technologies": ["python", "github-actions"],
  "contributors": ["alex.chen"],
  "references": ["onboarding", "iam"]
}
```

## Technology

```json
{
  "name": "github-actions",
  "category": "ci",
  "risk_note": "CI workflow names can expose deployment process assumptions."
}
```

## Exposure Reference

```json
{
  "id": "exp-001",
  "identity_ref": "id-alex-chen",
  "repository_ref": "identity-playbook-demo",
  "kind": "maintainer-reference",
  "value": "Maintainer alias appears in synthetic repository metadata.",
  "source": "synthetic-import",
  "severity": "low",
  "note": "Used to demonstrate identity-to-repository graph linkage."
}
```


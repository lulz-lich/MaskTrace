# MaskTrace

```text
MASKTRACE // AUTHORIZED IDENTITY EXPOSURE MAP
mode=imported-data-only  scraping=disabled  posture=defensive-red-team
```

MaskTrace is an identity and exposure correlation toolkit for authorized Red
Team reconnaissance. It maps imported usernames, emails, repositories, naming
patterns, technologies, and human attack surface risks into a concise exposure
graph and operator-style report.

MaskTrace is intentionally **not** a people-search, scraping, or doxxing tool.
The MVP works from local CSV/JSON imports and ships only synthetic demo data.

## Ethical Use

Use MaskTrace only for:

- Authorized security assessments.
- Internal identity exposure mapping.
- Synthetic demos, training, and tabletop exercises.
- Data already provided by the assessed organization.

Do not use MaskTrace to target private individuals, evade platform protections,
collect personal data without authorization, or enrich profiles through scraping.

## Features

- CLI interface with Typer.
- Import identities from CSV or JSON.
- Normalize names, emails, usernames, departments, profile references, repository names, and technologies.
- Detect identity naming patterns such as `first.last`, first initial plus last name, and department-prefixed handles.
- Correlate identities with repositories, technologies, and imported exposure references.
- Generate a JSON identity exposure graph.
- Export Markdown and dark terminal-style HTML reports.
- Show mission telemetry: graph density, severity matrix, posture, and technology surface.
- Includes synthetic demo data only.

## Install

```bash
python -m venv .venv
. .venv/Scripts/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Quick Start

Run the synthetic demo:

```bash
masktrace demo --out-dir examples/output
```

Analyze your own authorized imports:

```bash
masktrace analyze \
  --identities datasets/synthetic/identities.csv \
  --repositories datasets/synthetic/repositories.json \
  --technologies datasets/synthetic/technologies.json \
  --exposures datasets/synthetic/exposures.json \
  --ack-authorized \
  --out-dir examples/output
```

Generated files:

- `graph.json`: identity exposure graph.
- `graph.dot`: Graphviz DOT export for quick topology review.
- `summary.json`: machine-readable assessment summary.
- `findings.json`: machine-readable findings.
- `findings.csv`: spreadsheet-friendly findings.
- `report.md`: operator brief in Markdown.
- `report.html`: dark console-style HTML report.

Example CLI output:

```text
[+] graph      examples\output\graph.json
[+] dot        examples\output\graph.dot
[+] summary    examples\output\summary.json
[+] findings   examples\output\findings.json
[+] csv        examples\output\findings.csv
[+] markdown   examples\output\report.md
[+] html       examples\output\report.html

[mission telemetry]
  identities     : 5
  repositories   : 2
  graph          : 29 nodes / 29 edges
  graph density  : 0.036
  posture        : elevated
  findings       : H=0 M=5 L=4 I=5
```

Generate JSON Schemas:

```bash
masktrace schemas --out-dir docs/schemas
```

## Input Formats

Identity CSV columns:

```csv
id,full_name,email,username,department,profiles
```

`profiles` may contain pipe-separated references:

```csv
github:alex-chen|linkedin:alexchen-demo
```

JSON imports use arrays of objects matching the model names. See
`datasets/synthetic/` for complete examples.

## Development

```bash
pytest
ruff check .
```

Project layout:

```text
masktrace/
  cli/
  importers/
  correlation/
  graph/
  models/
  reports/
datasets/synthetic/
examples/
tests/
docs/
```

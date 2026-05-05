# MaskTrace 1.0.1 Release Notes

MaskTrace 1.0.1 is the recommended release. It preserves the 1.0.0 feature set
and fixes Python 3.10 compatibility for UTC timestamp generation in CI.

## Included

- Complete CLI workflow for demo and authorized analysis.
- Synthetic demo dataset.
- JSON graph, DOT graph, Markdown report, hacker-style HTML report, JSON/CSV
  findings, and machine-readable summary export.
- Finding IDs, risk scores, confidence, tags, evidence, and recommendations.
- JSON Schema generation.
- Safety gate for non-demo analysis with `--ack-authorized`.

## Safety

MaskTrace remains import-driven and does not perform scraping, doxxing, platform
bypassing, or unauthorized enrichment.


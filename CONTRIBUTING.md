# Contributing

Thank you for improving MaskTrace.

Before contributing, keep the project boundaries intact:

- No scraping by default.
- No doxxing workflows.
- No platform protection bypasses.
- No targeting private individuals.
- Prefer imported, authorized, or synthetic data.

## Local Checks

```bash
python -m pytest
ruff check .
```

## Pull Request Checklist

- The change is useful for authorized defensive or Red Team assessment work.
- Tests cover new behavior.
- Documentation mentions new commands, data formats, or safety implications.
- Generated demo data remains synthetic.


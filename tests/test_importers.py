from pathlib import Path

from masktrace.importers.loader import load_identities, load_repositories


ROOT = Path(__file__).resolve().parents[1]


def test_load_synthetic_identities_normalizes_values() -> None:
    identities = load_identities(ROOT / "datasets" / "synthetic" / "identities.csv")

    assert len(identities) == 5
    assert identities[0].full_name == "Alex Chen"
    assert identities[0].email == "alex.chen@example.test"
    assert identities[0].profiles[0].platform == "github"


def test_load_synthetic_repositories() -> None:
    repositories = load_repositories(ROOT / "datasets" / "synthetic" / "repositories.json")

    assert repositories[0].name == "identity-playbook-demo"
    assert "github-actions" in repositories[0].technologies


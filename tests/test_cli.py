from typer.testing import CliRunner

from masktrace.cli.app import app


def test_demo_command_writes_outputs(tmp_path) -> None:
    runner = CliRunner()

    result = runner.invoke(app, ["demo", "--out-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "graph.json").exists()
    assert (tmp_path / "graph.dot").exists()
    assert (tmp_path / "summary.json").exists()
    assert (tmp_path / "findings.json").exists()
    assert (tmp_path / "findings.csv").exists()
    assert (tmp_path / "report.md").exists()
    assert (tmp_path / "report.html").exists()


def test_analyze_requires_authorized_ack(tmp_path) -> None:
    runner = CliRunner()

    result = runner.invoke(
        app,
        [
            "analyze",
            "--identities",
            "datasets/synthetic/identities.csv",
            "--out-dir",
            str(tmp_path),
        ],
    )

    assert result.exit_code == 2
    assert "ack-authorized" in result.output


def test_schemas_command_writes_schema_files(tmp_path) -> None:
    runner = CliRunner()

    result = runner.invoke(app, ["schemas", "--out-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "Identity.schema.json").exists()
    assert (tmp_path / "AssessmentResult.schema.json").exists()

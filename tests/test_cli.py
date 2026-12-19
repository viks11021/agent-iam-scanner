import json

from typer.testing import CliRunner

from agent_iam_scanner.cli import app

from .conftest import requires_opa

runner = CliRunner()


def test_rules_lists_catalogue():
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0
    assert "AIS-001" in result.output
    assert "AIS-003" in result.output


@requires_opa
def test_scan_json_output(broken_path):
    result = runner.invoke(app, ["scan", "-i", str(broken_path), "-f", "json"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    assert doc["summary"]["total"] == 6
    assert doc["summary"]["high"] == 4


@requires_opa
def test_fail_on_high_exits_non_zero(broken_path, clean_path):
    assert runner.invoke(app, ["scan", "-i", str(broken_path), "--fail-on", "high"]).exit_code == 1
    assert runner.invoke(app, ["scan", "-i", str(clean_path), "--fail-on", "high"]).exit_code == 0


def test_missing_opa_gives_clear_error(broken_path):
    result = runner.invoke(app, ["scan", "-i", str(broken_path), "--opa", "/nonexistent/opa"])
    assert result.exit_code == 2

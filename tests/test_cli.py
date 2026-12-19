import json

from typer.testing import CliRunner

from agent_iam_scanner.cli import app

from .conftest import requires_opa

runner = CliRunner()


def test_rules_lists_catalogue():
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0
    assert "AIS-001" in result.output
    assert "AIS-011" in result.output


@requires_opa
def test_scan_json_output(broken_path):
    result = runner.invoke(app, ["scan", "-i", str(broken_path), "-f", "json"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    assert doc["summary"]["total"] == 21
    assert doc["summary"]["critical"] == 1


@requires_opa
def test_fail_on_high_exits_non_zero(broken_path, clean_path):
    assert runner.invoke(app, ["scan", "-i", str(broken_path), "--fail-on", "high"]).exit_code == 1
    assert runner.invoke(app, ["scan", "-i", str(clean_path), "--fail-on", "high"]).exit_code == 0


def test_missing_opa_gives_clear_error(broken_path):
    result = runner.invoke(app, ["scan", "-i", str(broken_path), "--opa", "/nonexistent/opa"])
    assert result.exit_code == 2


def test_scan_needs_some_input():
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2


def test_collect_needs_a_project_or_subscription(tmp_path):
    result = runner.invoke(app, ["collect", "-o", str(tmp_path / "g.json")])
    assert result.exit_code == 2


@requires_opa
def test_scan_merges_several_inputs(broken_path, clean_path):
    result = runner.invoke(
        app, ["scan", "-i", str(broken_path), "-i", str(clean_path), "-f", "json"]
    )
    assert result.exit_code == 0
    # the clean estate's deny policy and logging cover the broken estate's
    # GCP project too, so some findings go away once they are merged
    total = json.loads(result.output)["summary"]["total"]
    assert 0 < total < 21

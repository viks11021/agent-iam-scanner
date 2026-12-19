"""Runs the Rego rules over a graph with the OPA binary and returns findings."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from importlib import resources
from pathlib import Path

from .catalogue import CATALOGUE, RULES_VERSION
from .model import Finding, Graph, Severity

OPA_INSTALL_HINT = (
    "OPA was not found on PATH. Install it first, for example "
    "'brew install opa' on macOS, or download it from "
    "https://www.openpolicyagent.org/docs/latest/#running-opa"
)


class EngineError(RuntimeError):
    pass


def find_opa(opa_path: str | None = None) -> str:
    if opa_path:
        path = shutil.which(opa_path)
        if not path:
            raise EngineError(f"No runnable opa binary at {opa_path}. {OPA_INSTALL_HINT}")
        return path
    path = shutil.which("opa")
    if not path:
        raise EngineError(OPA_INSTALL_HINT)
    return path


def evaluate(
    graph: Graph, opa_path: str | None = None, rules_dir: Path | None = None
) -> list[Finding]:
    opa = find_opa(opa_path)
    with tempfile.TemporaryDirectory() as tmp:
        input_file = Path(tmp) / "input.json"
        input_file.write_text(json.dumps(graph.to_opa_input()))
        if rules_dir is not None:
            raw = _run_opa(opa, rules_dir, input_file)
        else:
            with resources.as_file(resources.files("agent_iam_scanner") / "rules") as packaged:
                raw = _run_opa(opa, Path(packaged), input_file)
    return _to_findings(raw)


def _run_opa(opa: str, rules_dir: Path, input_file: Path) -> dict:
    cmd = [
        opa,
        "eval",
        "--format",
        "json",
        "--data",
        str(rules_dir),
        "--ignore",
        "*_test.rego",
        "--input",
        str(input_file),
        "data.ais",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise EngineError(f"opa eval failed: {proc.stderr.strip() or proc.stdout.strip()}")
    out = json.loads(proc.stdout)
    try:
        return out["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError) as exc:
        raise EngineError(f"unexpected opa output: {proc.stdout[:500]}") from exc


def _to_findings(raw: dict) -> list[Finding]:
    findings: list[Finding] = []
    by_package = {info.package: info for info in CATALOGUE.values()}
    for package, value in sorted(raw.items()):
        info = by_package.get(package)
        if info is None or not isinstance(value, dict):
            continue
        for item in value.get("deny", []):
            severity = Severity(item.get("severity", info.default_severity.value))
            agent_ids = list(item.get("agent_ids", []))
            findings.append(
                Finding(
                    fingerprint=Finding.make_fingerprint(
                        info.id,
                        item["cloud"],
                        item["identity_id"],
                        item.get("scope", ""),
                        item.get("role_id", ""),
                        agent_ids,
                    ),
                    rule=info.id,
                    title=info.title,
                    severity=severity,
                    cloud=item["cloud"],
                    identity_id=item["identity_id"],
                    agent_ids=agent_ids,
                    scope=item.get("scope", ""),
                    role_id=item.get("role_id", ""),
                    message=item["message"],
                    evidence=[e for e in item.get("evidence", []) if e],
                    rule_version=RULES_VERSION,
                )
            )
    findings.sort(key=lambda f: (-f.severity.rank, f.rule, f.cloud, f.identity_id, f.scope))
    return findings

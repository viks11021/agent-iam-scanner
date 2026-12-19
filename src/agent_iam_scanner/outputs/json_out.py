from __future__ import annotations

import json
from datetime import datetime, timezone

from .. import __version__
from ..catalogue import RULES_VERSION
from ..model import Finding


def to_json(findings: list[Finding]) -> str:
    doc = {
        "tool": "agent-iam-scanner",
        "tool_version": __version__,
        "rules_version": RULES_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": _summary(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    return json.dumps(doc, indent=2)


def _summary(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity.value] += 1
    counts["total"] = len(findings)
    return counts

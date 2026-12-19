"""Rule catalogue: id, title and default severity for every rule.

A rule can raise or lower its own severity per finding (AIS-003 does, based on
the role). Otherwise the default here applies.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Severity

RULES_VERSION = "2026.12.1"


@dataclass(frozen=True)
class RuleInfo:
    id: str
    package: str
    title: str
    default_severity: Severity


CATALOGUE: dict[str, RuleInfo] = {
    r.id: r
    for r in [
        RuleInfo("AIS-001", "ais_001", "Several agents share one identity", Severity.HIGH),
        RuleInfo("AIS-003", "ais_003", "Bindings left behind", Severity.MEDIUM),
    ]
}

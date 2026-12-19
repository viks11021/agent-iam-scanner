"""Rule catalogue: id, title and default severity for every rule.

A rule can raise or lower its own severity per finding (AIS-003 and AIS-011
do, based on the role). Otherwise the default here applies.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Severity

RULES_VERSION = "2026.12.2"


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
        RuleInfo("AIS-002", "ais_002", "Agent runs as a default identity", Severity.HIGH),
        RuleInfo("AIS-003", "ais_003", "Bindings left behind", Severity.MEDIUM),
        RuleInfo("AIS-004", "ais_004", "Broad or log-tampering role", Severity.HIGH),
        RuleInfo("AIS-005", "ais_005", "No guardrail above an agent identity", Severity.MEDIUM),
        RuleInfo("AIS-006", "ais_006", "Data access logs off", Severity.MEDIUM),
        RuleInfo("AIS-007", "ais_007", "Mostly unused permissions", Severity.LOW),
        RuleInfo("AIS-008", "ais_008", "Key or secret on an agent identity", Severity.HIGH),
        RuleInfo("AIS-009", "ais_009", "Test agent can reach production", Severity.MEDIUM),
        RuleInfo("AIS-010", "ais_010", "Agent has no owner", Severity.LOW),
        RuleInfo("AIS-011", "ais_011", "Agent identity can grant itself access", Severity.CRITICAL),
    ]
}

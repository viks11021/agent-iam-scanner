from __future__ import annotations

from collections import Counter

from ..model import Finding


def to_table(findings: list[Finding]) -> str:
    if not findings:
        return "No findings."

    counts = Counter(f.severity.value for f in findings)
    lines = [
        f"{len(findings)} findings: "
        + ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low") if counts[s]),
        "",
    ]
    header = ("SEVERITY", "RULE", "CLOUD", "FINDING")
    rows = [(f.severity.value.upper(), f.rule, f.cloud, f.message) for f in findings]
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(3)]
    fmt = f"{{:<{widths[0]}}}  {{:<{widths[1]}}}  {{:<{widths[2]}}}  {{}}"
    lines.append(fmt.format(*header))
    lines.extend(fmt.format(*r) for r in rows)
    return "\n".join(lines)

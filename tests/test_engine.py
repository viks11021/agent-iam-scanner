from collections import Counter

from agent_iam_scanner.adapters.file import load_graph
from agent_iam_scanner.engine import evaluate

from .conftest import requires_opa


@requires_opa
def test_broken_estate_gives_expected_findings(broken_path):
    findings = evaluate(load_graph(broken_path))

    assert Counter(f.rule for f in findings) == {
        "AIS-001": 2,
        "AIS-002": 1,
        "AIS-003": 4,
        "AIS-004": 2,
        "AIS-005": 3,
        "AIS-006": 2,
        "AIS-007": 1,
        "AIS-008": 1,
        "AIS-009": 1,
        "AIS-010": 2,
        "AIS-011": 2,
    }
    assert Counter(f.severity.value for f in findings) == {
        "critical": 1,
        "high": 9,
        "medium": 8,
        "low": 3,
    }

    shared_gcp = next(f for f in findings if f.rule == "AIS-001" and f.cloud == "gcp")
    assert len(shared_gcp.agent_ids) == 4
    assert "test or demo" in shared_gcp.message

    dormant = next(f for f in findings if f.identity_id.startswith("4444"))
    assert dormant.rule == "AIS-003"
    assert "no live agent" in dormant.message


@requires_opa
def test_clean_estate_gives_no_findings(clean_path):
    assert evaluate(load_graph(clean_path)) == []


@requires_opa
def test_findings_are_sorted_most_severe_first(broken_path):
    ranks = [f.severity.rank for f in evaluate(load_graph(broken_path))]
    assert ranks == sorted(ranks, reverse=True)


@requires_opa
def test_fingerprints_are_unique(broken_path):
    findings = evaluate(load_graph(broken_path))
    assert len({f.fingerprint for f in findings}) == len(findings)


@requires_opa
def test_every_catalogue_rule_fires_on_the_broken_estate(broken_path):
    from agent_iam_scanner.catalogue import CATALOGUE

    fired = {f.rule for f in evaluate(load_graph(broken_path))}
    assert fired == set(CATALOGUE)

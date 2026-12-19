import pytest
from pydantic import ValidationError

from agent_iam_scanner.adapters.file import load_graph
from agent_iam_scanner.model import Finding, Graph


def test_examples_are_valid_graphs(broken_path, clean_path):
    broken = load_graph(broken_path)
    clean = load_graph(clean_path)
    assert len(broken.agents) == 8
    assert len(clean.agents) == 3


def test_unknown_fields_are_rejected():
    with pytest.raises(ValidationError):
        Graph.model_validate({"agents": [], "surprise": 1})


def test_fingerprint_is_stable_and_order_independent():
    a = Finding.make_fingerprint("AIS-001", "gcp", "sa", "p", "", ["x", "y"])
    b = Finding.make_fingerprint("AIS-001", "gcp", "sa", "p", "", ["y", "x"])
    c = Finding.make_fingerprint("AIS-001", "gcp", "sa", "p2", "", ["x", "y"])
    assert a == b
    assert a != c
    assert len(a) == 16


def test_merge_keeps_shared_identities_and_roles_once(broken_path):
    g = load_graph(broken_path)
    merged = Graph.merge([g, g])
    assert len(merged.agents) == 2 * len(g.agents)
    assert len(merged.identities) == len(g.identities)
    assert len(merged.roles) == len(g.roles)

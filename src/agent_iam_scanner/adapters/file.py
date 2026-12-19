"""Loads a neutral graph from a JSON file (fixtures, examples, saved scans)."""

from __future__ import annotations

import json
from pathlib import Path

from ..model import Graph


def load_graph(path: str | Path) -> Graph:
    data = json.loads(Path(path).read_text())
    return Graph.model_validate(data)

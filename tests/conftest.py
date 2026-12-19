import shutil
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

requires_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa binary not on PATH")


@pytest.fixture
def broken_path() -> Path:
    return EXAMPLES / "broken_estate.json"


@pytest.fixture
def clean_path() -> Path:
    return EXAMPLES / "clean_estate.json"

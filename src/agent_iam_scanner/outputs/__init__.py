"""Output formats. Every format is built from the same list of findings."""

from .json_out import to_json
from .table import to_table

__all__ = ["to_json", "to_table"]

"""Command line entry point."""

from __future__ import annotations

from enum import Enum
from pathlib import Path

import typer

from . import __version__
from .adapters.file import load_graph
from .catalogue import CATALOGUE, RULES_VERSION
from .engine import EngineError, evaluate
from .model import Severity
from .outputs import to_json, to_table

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Find identity gaps around AI agents on GCP and Azure. Read-only.",
)


class OutputFormat(str, Enum):
    table = "table"
    json = "json"


class FailOn(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    never = "never"


@app.command()
def scan(
    input_file: Path = typer.Option(
        ...,
        "--input",
        "-i",
        exists=True,
        dir_okay=False,
        help="Neutral graph as JSON. Live GCP and Azure collection comes in a later version.",
    ),
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write to a file, not stdout."),
    fail_on: FailOn = typer.Option(
        FailOn.never, "--fail-on", help="Exit 1 if any finding is at or above this severity."
    ),
    opa: str | None = typer.Option(None, "--opa", help="Path to the opa binary."),
) -> None:
    """Run every rule over a graph and report findings."""
    graph = load_graph(input_file)
    try:
        findings = evaluate(graph, opa_path=opa)
    except EngineError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc

    text = to_json(findings) if fmt is OutputFormat.json else to_table(findings)
    if output:
        output.write_text(text + "\n")
        typer.echo(f"Wrote {len(findings)} findings to {output}")
    else:
        typer.echo(text)

    if fail_on is not FailOn.never:
        threshold = Severity(fail_on.value).rank
        if any(f.severity.rank >= threshold for f in findings):
            raise typer.Exit(1)


@app.command()
def rules() -> None:
    """List the rules this version ships."""
    typer.echo(f"Rules version {RULES_VERSION}")
    for info in CATALOGUE.values():
        typer.echo(f"{info.id}  {info.default_severity.value:<8}  {info.title}")


@app.command()
def version() -> None:
    """Print the tool version."""
    typer.echo(__version__)


if __name__ == "__main__":
    app()

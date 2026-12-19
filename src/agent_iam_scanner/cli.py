"""Command line entry point."""

from __future__ import annotations

from enum import Enum
from pathlib import Path

import typer

from . import __version__
from .adapters.file import load_graph
from .catalogue import CATALOGUE, RULES_VERSION
from .engine import EngineError, evaluate
from .model import Graph, Severity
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


GCP_PROJECT = typer.Option(None, "--gcp-project", help="GCP project ID to scan live. Repeatable.")
GCP_LOCATION = typer.Option(
    None,
    "--gcp-location",
    help="Agent Engine location to check. Repeatable. Default: a common set.",
)
GCP_ORG = typer.Option(None, "--gcp-org", help="GCP organization ID, to read org deny policies.")
AZURE_SUB = typer.Option(
    None, "--azure-subscription", help="Azure subscription ID to scan live. Repeatable."
)


def _collect_live(
    gcp_projects: list[str] | None,
    gcp_locations: list[str] | None,
    gcp_org: str | None,
    azure_subscriptions: list[str] | None,
) -> list[Graph]:
    from .adapters.live import MissingExtra

    graphs: list[Graph] = []
    warnings: list[str] = []
    try:
        if gcp_projects:
            from .adapters.gcp import DEFAULT_LOCATIONS, GcpCollector
            from .adapters.live import gcp_http

            http = gcp_http()
            for project in gcp_projects:
                c = GcpCollector(
                    http,
                    project,
                    tuple(gcp_locations) if gcp_locations else DEFAULT_LOCATIONS,
                    gcp_org,
                )
                graphs.append(c.collect())
                warnings += c.warnings
        if azure_subscriptions:
            from .adapters.azure import AzureCollector
            from .adapters.live import azure_http

            http = azure_http()
            for sub in azure_subscriptions:
                c = AzureCollector(http, sub)
                graphs.append(c.collect())
                warnings += c.warnings
    except MissingExtra as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc
    for w in warnings:
        typer.secho(f"warning: {w}", fg=typer.colors.YELLOW, err=True)
    return graphs


@app.command()
def collect(
    output: Path = typer.Option(..., "--output", "-o", help="Where to save the graph (JSON)."),
    gcp_project: list[str] | None = GCP_PROJECT,
    gcp_location: list[str] | None = GCP_LOCATION,
    gcp_org: str | None = GCP_ORG,
    azure_subscription: list[str] | None = AZURE_SUB,
) -> None:
    """Read live GCP and Azure data and save it as a neutral graph, without scanning."""
    if not gcp_project and not azure_subscription:
        typer.secho("Give at least one --gcp-project or --azure-subscription.", err=True)
        raise typer.Exit(2)
    graph = Graph.merge(_collect_live(gcp_project, gcp_location, gcp_org, azure_subscription))
    output.write_text(graph.model_dump_json(indent=2) + "\n")
    typer.echo(f"Wrote {len(graph.agents)} agents and {len(graph.grants)} grants to {output}")


@app.command()
def scan(
    input_file: list[Path] | None = typer.Option(
        None,
        "--input",
        "-i",
        exists=True,
        dir_okay=False,
        help="Neutral graph as JSON (from collect, or hand-made). Repeatable.",
    ),
    gcp_project: list[str] | None = GCP_PROJECT,
    gcp_location: list[str] | None = GCP_LOCATION,
    gcp_org: str | None = GCP_ORG,
    azure_subscription: list[str] | None = AZURE_SUB,
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format", "-f"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write to a file, not stdout."),
    fail_on: FailOn = typer.Option(
        FailOn.never, "--fail-on", help="Exit 1 if any finding is at or above this severity."
    ),
    opa: str | None = typer.Option(None, "--opa", help="Path to the opa binary."),
) -> None:
    """Run every rule over saved graphs, live projects and subscriptions, or both."""
    if not input_file and not gcp_project and not azure_subscription:
        typer.secho("Give --input, --gcp-project or --azure-subscription.", err=True)
        raise typer.Exit(2)
    graphs = [load_graph(p) for p in input_file or []]
    if gcp_project or azure_subscription:
        graphs += _collect_live(gcp_project, gcp_location, gcp_org, azure_subscription)
    graph = graphs[0] if len(graphs) == 1 else Graph.merge(graphs)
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

"""Command line: ``coverproof profile | assess | layer | gaps``."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Annotated

import typer

from . import report
from .pipeline import Assessment, Workspace, assess, load_workspace
from .registry import RegistryError, load_inventory, load_registry
from .rules import RuleError
from .telemetry import load_profiles

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="ATT&CK coverage counted from evidence rather than from rule tags.",
)

Rules = Annotated[Path, typer.Option("--rules", help="Directory of Sigma-subset rules (*.yml).")]
Emulation = Annotated[
    Path, typer.Option("--emulation", help="Directory of <technique id>.jsonl emulation samples.")
]
Registry = Annotated[Path, typer.Option("--registry", help="Data-source registry YAML.")]
Data = Annotated[
    Path,
    typer.Option("--data", help="Telemetry directory (inventory.csv, telemetry/, baseline.jsonl)."),
]
Attack = Annotated[
    Path | None, typer.Option("--attack", help="ATT&CK subset JSON (default: bundled).")
]
Out = Annotated[Path | None, typer.Option("--out", help="Write to this file instead of stdout.")]


def _guard[T](action: Callable[[], T]) -> T:
    try:
        return action()
    except (RuleError, RegistryError, FileNotFoundError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc


def _run(rules: Path, emulation: Path, registry: Path, data: Path, attack: Path | None):
    def action() -> tuple[Workspace, Assessment]:
        ws = load_workspace(rules, emulation, registry, data, attack)
        return ws, assess(ws)

    return _guard(action)


def _emit(text: str, out: Path | None) -> None:
    if out is None:
        typer.echo(text, nl=False)
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        typer.echo(f"wrote {out}", err=True)


@app.command()
def profile(
    registry: Registry = Path("registry.yml"),
    data: Data = Path("out/data"),
    as_json: Annotated[bool, typer.Option("--json", help="Full profile as JSON.")] = False,
) -> None:
    """Profile each telemetry stream: events, field fill, host coverage, fill by OU."""

    def action() -> str:
        reg = load_registry(registry)
        inventory = load_inventory(data / "inventory.csv")
        profiles = load_profiles(reg, inventory, data / "telemetry")
        if as_json:
            import json

            return json.dumps([profiles[k].to_dict() for k in sorted(profiles)], indent=2) + "\n"
        return report.profile_markdown(profiles)

    typer.echo(_guard(action), nl=False)


@app.command(name="assess")
def assess_command(
    rules: Rules = Path("rules"),
    emulation: Emulation = Path("emulation"),
    registry: Registry = Path("registry.yml"),
    data: Data = Path("out/data"),
    attack: Attack = None,
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
    out: Out = None,
) -> None:
    """Score every rule, roll scores up to techniques and print paper versus effective coverage."""
    ws, result = _run(rules, emulation, registry, data, attack)
    text = (
        report.assess_json(result.verdicts, result.techniques)
        if as_json
        else report.assess_markdown(result.verdicts, result.techniques, ws.catalog)
    )
    _emit(text, out)


@app.command()
def layer(
    rules: Rules = Path("rules"),
    emulation: Emulation = Path("emulation"),
    registry: Registry = Path("registry.yml"),
    data: Data = Path("out/data"),
    attack: Attack = None,
    name: Annotated[
        str, typer.Option("--name", help="Layer name.")
    ] = "coverproof effective coverage",
    out: Out = None,
) -> None:
    """Write an ATT&CK Navigator layer (format 4.5) of effective scores."""
    ws, result = _run(rules, emulation, registry, data, attack)
    _emit(report.render_layer(report.navigator_layer(result.techniques, ws.catalog, name)), out)


@app.command()
def gaps(
    rules: Rules = Path("rules"),
    emulation: Emulation = Path("emulation"),
    registry: Registry = Path("registry.yml"),
    data: Data = Path("out/data"),
    attack: Attack = None,
    out: Out = None,
) -> None:
    """List each technique's blocking reason and the OU or field to fix."""
    ws, result = _run(rules, emulation, registry, data, attack)
    _emit(report.gaps_markdown(result.techniques, ws.catalog), out)


if __name__ == "__main__":
    app()

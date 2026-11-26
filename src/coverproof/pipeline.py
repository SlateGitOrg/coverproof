"""Load every input and run the assessment end to end.

Layout of the telemetry data directory (written by ``python -m coverproof.synth``)::

    <data>/inventory.csv          host,platform,ou
    <data>/telemetry/<stream>.jsonl
    <data>/baseline.jsonl         benign events, each tagged with its ``stream``
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .attack import Catalog, TechniqueResult, load_catalog, score_techniques
from .registry import Inventory, Registry, load_inventory, load_registry
from .rules import Rule, load_rules
from .telemetry import StreamProfile, load_profiles, read_jsonl
from .verdict import RuleVerdict, assess_rules

Events = dict[str, list[dict[str, Any]]]


@dataclass
class Workspace:
    rules: list[Rule]
    registry: Registry
    inventory: Inventory
    profiles: dict[str, StreamProfile]
    emulation: Events  # technique id -> emulation events
    baseline: Events  # stream -> benign baseline events
    catalog: Catalog


@dataclass
class Assessment:
    verdicts: list[RuleVerdict]
    techniques: list[TechniqueResult]


def load_emulation(directory: Path) -> Events:
    """Read ``<technique id>.jsonl`` files; the file stem names the technique."""
    samples: Events = {}
    for path in sorted(Path(directory).glob("*.jsonl")):
        samples[path.stem.upper()] = read_jsonl(path)
    return samples


def load_baseline(path: Path) -> Events:
    by_stream: Events = defaultdict(list)
    for event in read_jsonl(path):
        by_stream[str(event.get("stream", ""))].append(event)
    return dict(by_stream)


def load_workspace(
    rules: Path,
    emulation: Path,
    registry: Path,
    data: Path,
    attack: Path | None = None,
) -> Workspace:
    data = Path(data)
    for needed in (data / "inventory.csv", data / "baseline.jsonl", data / "telemetry"):
        if not needed.exists():
            raise FileNotFoundError(
                f"{needed} not found; generate the samples with "
                f"`python -m coverproof.synth --out {data}`"
            )
    reg = load_registry(registry)
    inventory = load_inventory(data / "inventory.csv")
    return Workspace(
        rules=load_rules(rules),
        registry=reg,
        inventory=inventory,
        profiles=load_profiles(reg, inventory, data / "telemetry"),
        emulation=load_emulation(emulation),
        baseline=load_baseline(data / "baseline.jsonl"),
        catalog=load_catalog(attack),
    )


def assess(ws: Workspace) -> Assessment:
    verdicts = assess_rules(ws.rules, ws.registry, ws.profiles, ws.emulation, ws.baseline)
    return Assessment(verdicts, score_techniques(ws.catalog, verdicts))

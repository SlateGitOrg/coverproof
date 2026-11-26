"""Profile JSONL telemetry samples, one stream per file.

For each stream the profiler reports the event count, the fill rate of every field path (the share
of events where the field is present, non-null and non-empty), host coverage (distinct inventory
hosts emitting the stream divided by in-scope hosts of the stream's platform) and the fill rate
broken down by organisational unit through the asset inventory.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .matcher import lookup
from .registry import Inventory, Registry, Source

UNKNOWN_OU = "(unknown)"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with Path(path).open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{number}: invalid JSON: {exc.msg}") from exc
    return events


def flatten(event: Mapping[str, Any], prefix: str = "") -> Iterator[tuple[str, Any]]:
    """Yield ``(dotted.path, value)`` for every leaf of a nested event."""
    for key, value in event.items():
        path = f"{prefix}{key}"
        if isinstance(value, Mapping):
            yield from flatten(value, f"{path}.")
        else:
            yield path, value


def is_populated(value: Any) -> bool:
    return value is not None and value != "" and value != [] and value != {}


@dataclass
class StreamProfile:
    stream: str
    onboarded: bool
    platform: str
    events: int = 0
    fill: dict[str, float] = field(default_factory=dict)
    fill_by_ou: dict[str, dict[str, float]] = field(default_factory=dict)
    hosts_seen: int = 0
    hosts_in_scope: int = 0
    unknown_hosts: int = 0
    missing_by_ou: dict[str, int] = field(default_factory=dict)

    @property
    def host_coverage(self) -> float:
        return self.hosts_seen / self.hosts_in_scope if self.hosts_in_scope else 0.0

    def fill_of(self, path: str) -> float:
        return self.fill.get(path, 0.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stream": self.stream,
            "onboarded": self.onboarded,
            "platform": self.platform,
            "events": self.events,
            "hosts_seen": self.hosts_seen,
            "hosts_in_scope": self.hosts_in_scope,
            "host_coverage": round(self.host_coverage, 4),
            "unknown_hosts": self.unknown_hosts,
            "missing_by_ou": dict(sorted(self.missing_by_ou.items())),
            "fill": {k: round(v, 4) for k, v in sorted(self.fill.items())},
            "fill_by_ou": {
                path: {ou: round(rate, 4) for ou, rate in sorted(by_ou.items())}
                for path, by_ou in sorted(self.fill_by_ou.items())
            },
        }


def profile_events(
    source: Source, events: Iterable[Mapping[str, Any]], inventory: Inventory
) -> StreamProfile:
    populated: Counter[str] = Counter()
    populated_by_ou: dict[str, Counter[str]] = defaultdict(Counter)
    events_by_ou: Counter[str] = Counter()
    hosts: set[str] = set()
    unknown: set[str] = set()
    total = 0
    for event in events:
        total += 1
        found, host_value = lookup(event, source.host_field)
        asset = inventory.get(str(host_value)) if found and host_value else None
        if asset is not None:
            hosts.add(asset.host.lower())
        elif found and host_value:
            unknown.add(str(host_value).lower())
        ou = asset.ou if asset else UNKNOWN_OU
        events_by_ou[ou] += 1
        for path, value in flatten(event):
            if is_populated(value):
                populated[path] += 1
                populated_by_ou[path][ou] += 1

    in_scope = inventory.in_scope(source.platform)
    scope_hosts = {a.host.lower() for a in in_scope}
    emitting = hosts & scope_hosts
    missing: Counter[str] = Counter(a.ou for a in in_scope if a.host.lower() not in emitting)
    fill = {path: count / total for path, count in populated.items()} if total else {}
    fill_by_ou = {
        path: {ou: counts[ou] / events_by_ou[ou] for ou in events_by_ou}
        for path, counts in populated_by_ou.items()
    }
    return StreamProfile(
        stream=source.stream,
        onboarded=source.onboarded,
        platform=source.platform,
        events=total,
        fill=fill,
        fill_by_ou=fill_by_ou,
        hosts_seen=len(emitting),
        hosts_in_scope=len(in_scope),
        unknown_hosts=len(unknown),
        missing_by_ou=dict(missing),
    )


def load_profiles(
    registry: Registry, inventory: Inventory, directory: Path
) -> dict[str, StreamProfile]:
    """Profile ``<directory>/<stream>.jsonl`` for each registry source (no file = no events)."""
    profiles: dict[str, StreamProfile] = {}
    for source in registry.sources:
        path = Path(directory) / f"{source.stream}.jsonl"
        events = read_jsonl(path) if path.exists() else []
        profiles[source.stream] = profile_events(source, events, inventory)
    return profiles

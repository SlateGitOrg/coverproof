"""Data-source registry and asset inventory.

The registry maps each Sigma ``logsource`` to a telemetry stream and an alias table (rule field
name to telemetry path). A source can be declared but not onboarded: rules that need it are
blind. The inventory is a CSV of ``host,platform,ou`` used to compute host coverage and to break
field fill rates down by organisational unit.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

import yaml

from .rules import LogSource

PLATFORMS = ("windows", "linux", "any")


class RegistryError(ValueError):
    """The registry or inventory file is malformed."""


@dataclass(frozen=True)
class Source:
    id: str
    logsource: LogSource
    stream: str
    platform: str = "any"
    onboarded: bool = True
    host_field: str = "host.name"
    aliases: dict[str, str] = field(default_factory=dict)

    def path_for(self, rule_field: str) -> str:
        return self.aliases.get(rule_field, rule_field)


@dataclass(frozen=True)
class Registry:
    sources: tuple[Source, ...]

    def find(self, logsource: LogSource) -> Source | None:
        for source in self.sources:
            if source.logsource.key == logsource.key:
                return source
        return None


@dataclass(frozen=True)
class Asset:
    host: str
    platform: str
    ou: str


@dataclass(frozen=True)
class Inventory:
    assets: tuple[Asset, ...]

    @cached_property
    def _by_host(self) -> dict[str, Asset]:
        return {a.host.lower(): a for a in self.assets}

    def get(self, host: str) -> Asset | None:
        return self._by_host.get(host.lower())

    def in_scope(self, platform: str) -> list[Asset]:
        if platform == "any":
            return list(self.assets)
        return [a for a in self.assets if a.platform == platform]


def parse_registry(data: object, origin: str = "<string>") -> Registry:
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        raise RegistryError(f"registry ({origin}): expected a mapping with a 'sources' list")
    sources: list[Source] = []
    for index, raw in enumerate(data["sources"]):
        where = f"registry ({origin}) source #{index + 1}"
        if not isinstance(raw, dict):
            raise RegistryError(f"{where}: must be a mapping")
        for key in ("id", "match", "stream"):
            if key not in raw:
                raise RegistryError(f"{where}: missing {key!r}")
        match = raw["match"]
        if (
            not isinstance(match, dict)
            or not match
            or set(match) - {"product", "category", "service"}
        ):
            raise RegistryError(f"{where}: 'match' needs product, category and/or service only")
        platform = str(raw.get("platform", "any")).lower()
        if platform not in PLATFORMS:
            raise RegistryError(f"{where}: platform must be one of {', '.join(PLATFORMS)}")
        aliases = raw.get("aliases") or {}
        if not isinstance(aliases, dict):
            raise RegistryError(f"{where}: 'aliases' must be a mapping")
        sources.append(
            Source(
                id=str(raw["id"]),
                logsource=LogSource(**{k: str(v).lower() for k, v in match.items()}),
                stream=str(raw["stream"]),
                platform=platform,
                onboarded=bool(raw.get("onboarded", True)),
                host_field=str(raw.get("host_field", "host.name")),
                aliases={str(k): str(v) for k, v in aliases.items()},
            )
        )
    for attribute in ("id", "stream"):
        seen: set[str] = set()
        for source in sources:
            value = getattr(source, attribute)
            if value in seen:
                raise RegistryError(f"registry ({origin}): duplicate {attribute} {value!r}")
            seen.add(value)
    keys = [s.logsource.key for s in sources]
    if len(set(keys)) != len(keys):
        raise RegistryError(f"registry ({origin}): two sources match the same logsource")
    return Registry(tuple(sources))


def load_registry(path: Path) -> Registry:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RegistryError(f"registry ({Path(path).name}): invalid YAML: {exc}") from exc
    return parse_registry(data, Path(path).name)


def load_inventory(path: Path) -> Inventory:
    assets: list[Asset] = []
    with Path(path).open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or set(reader.fieldnames) != {"host", "platform", "ou"}:
            raise RegistryError(f"inventory ({Path(path).name}): header must be host,platform,ou")
        for row in reader:
            platform = row["platform"].strip().lower()
            if platform not in ("windows", "linux"):
                raise RegistryError(
                    f"inventory ({Path(path).name}): unknown platform {platform!r} "
                    f"for {row['host']}"
                )
            assets.append(Asset(row["host"].strip(), platform, row["ou"].strip()))
    names = [a.host.lower() for a in assets]
    if len(set(names)) != len(names):
        raise RegistryError(f"inventory ({Path(path).name}): duplicate host names")
    return Inventory(tuple(assets))

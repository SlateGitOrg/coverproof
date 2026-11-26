from __future__ import annotations

import json
from pathlib import Path

import pytest

from coverproof import synth
from coverproof.pipeline import Workspace
from coverproof.registry import (
    Asset,
    Inventory,
    RegistryError,
    load_inventory,
    load_registry,
    parse_registry,
)
from coverproof.rules import LogSource
from coverproof.telemetry import is_populated, profile_events, read_jsonl

from .conftest import REGISTRY


def test_registry_maps_logsources_to_streams() -> None:
    registry = load_registry(REGISTRY)
    source = registry.find(LogSource(product="windows", category="process_creation"))
    assert source is not None
    assert source.stream == "win_process"
    assert source.path_for("CommandLine") == "process.command_line"
    assert source.path_for("Unmapped") == "Unmapped"
    dns = registry.find(LogSource(category="dns"))
    assert dns is not None and dns.onboarded is False
    assert registry.find(LogSource(product="macos", category="process_creation")) is None


def test_subject_sid_is_deliberately_unaliased() -> None:
    registry = load_registry(REGISTRY)
    security = registry.find(LogSource(product="windows", service="security"))
    assert security is not None
    assert "SubjectUserSid" not in security.aliases


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({}, "expected a mapping with a 'sources' list"),
        ({"sources": [{"id": "a", "stream": "s"}]}, "missing 'match'"),
        ({"sources": [{"id": "a", "stream": "s", "match": {"vendor": "x"}}]}, "product, category"),
        (
            {"sources": [{"id": "a", "stream": "s", "match": {"product": "x"}, "platform": "bsd"}]},
            "platform must be one of",
        ),
        (
            {
                "sources": [
                    {"id": "a", "stream": "s1", "match": {"product": "x"}},
                    {"id": "b", "stream": "s2", "match": {"product": "x"}},
                ]
            },
            "two sources match the same logsource",
        ),
        (
            {
                "sources": [
                    {"id": "a", "stream": "s", "match": {"product": "x"}},
                    {"id": "b", "stream": "s", "match": {"product": "y"}},
                ]
            },
            "duplicate stream",
        ),
    ],
)
def test_registry_validation(data: dict, message: str) -> None:
    with pytest.raises(RegistryError, match=message):
        parse_registry(data, "fixture")


def test_inventory_validation(tmp_path: Path) -> None:
    bad = tmp_path / "inv.csv"
    bad.write_text("host,platform\nA,windows\n")
    with pytest.raises(RegistryError, match="header must be host,platform,ou"):
        load_inventory(bad)
    bad.write_text("host,platform,ou\nA,windows,X\na,windows,Y\n")
    with pytest.raises(RegistryError, match="duplicate host names"):
        load_inventory(bad)
    bad.write_text("host,platform,ou\nA,plan9,X\n")
    with pytest.raises(RegistryError, match="unknown platform"):
        load_inventory(bad)


def test_synthetic_inventory_has_120_hosts(data_dir: Path) -> None:
    inventory = load_inventory(data_dir / "inventory.csv")
    assert len(inventory.assets) == 120
    assert len(inventory.in_scope("windows")) == 100
    assert len(inventory.in_scope("linux")) == 20
    ous = {a.ou for a in inventory.in_scope("windows")}
    assert ous == {"Stores", "Corporate", "Warehouse", "Servers"}


# --- profiler on small hand-built samples ----------------------------------------------------


def tiny_source():
    registry = parse_registry(
        {
            "sources": [
                {"id": "p", "stream": "s", "match": {"product": "windows"}, "platform": "windows"}
            ]
        },
        "fixture",
    )
    return registry.sources[0]


def test_populated_means_present_non_null_non_empty() -> None:
    assert is_populated("x") and is_populated(0) and is_populated(False)
    assert not is_populated(None) and not is_populated("") and not is_populated([])


def test_profiler_fill_host_coverage_and_ou_breakdown() -> None:
    inventory = Inventory(
        (
            Asset("A", "windows", "OU1"),
            Asset("B", "windows", "OU1"),
            Asset("C", "windows", "OU2"),
            Asset("D", "windows", "OU2"),
            Asset("L", "linux", "OU3"),
        )
    )
    events = [
        {"host": {"name": "A"}, "cmd": "x", "user": "u"},
        {"host": {"name": "A"}, "cmd": "", "user": "u"},
        {"host": {"name": "C"}, "cmd": None, "user": "u"},
        {"host": {"name": "C"}, "cmd": "y", "user": "u"},
        {"host": {"name": "ghost"}, "user": "u"},
    ]
    profile = profile_events(tiny_source(), events, inventory)
    assert profile.events == 5
    assert profile.fill["cmd"] == pytest.approx(2 / 5)
    assert profile.fill["user"] == 1.0
    assert profile.fill_by_ou["cmd"]["OU1"] == pytest.approx(0.5)
    assert profile.fill_by_ou["cmd"]["OU2"] == pytest.approx(0.5)
    assert profile.fill_by_ou["cmd"]["(unknown)"] == 0.0
    assert (profile.hosts_seen, profile.hosts_in_scope) == (2, 4)
    assert profile.host_coverage == 0.5
    assert profile.unknown_hosts == 1
    assert profile.missing_by_ou == {"OU1": 1, "OU2": 1}


def test_profiler_with_no_events_has_zero_coverage() -> None:
    profile = profile_events(tiny_source(), [], Inventory((Asset("A", "windows", "X"),)))
    assert profile.events == 0 and profile.host_coverage == 0.0 and profile.fill == {}


def test_read_jsonl_reports_the_bad_line(tmp_path: Path) -> None:
    path = tmp_path / "s.jsonl"
    path.write_text('{"a": 1}\n\nnot json\n')
    with pytest.raises(ValueError, match=r"s\.jsonl:3: invalid JSON"):
        read_jsonl(path)


# --- planted conditions in the generated telemetry -------------------------------------------


def test_command_line_fill_is_55_percent_and_zero_in_stores(workspace: Workspace) -> None:
    profile = workspace.profiles["win_process"]
    assert profile.fill_of("process.command_line") == pytest.approx(0.55, abs=0.02)
    by_ou = profile.fill_by_ou["process.command_line"]
    assert by_ou["Stores"] == 0.0
    assert by_ou["Corporate"] == by_ou["Warehouse"] == by_ou["Servers"] == 1.0
    assert profile.fill_of("process.executable") == 1.0


def test_script_block_host_coverage_is_70_percent(workspace: Workspace) -> None:
    profile = workspace.profiles["win_powershell"]
    assert profile.host_coverage == pytest.approx(0.70, abs=0.02)
    assert (profile.hosts_seen, profile.hosts_in_scope) == (70, 100)


def test_dns_is_not_onboarded_and_has_zero_coverage(workspace: Workspace) -> None:
    profile = workspace.profiles["dns"]
    assert profile.onboarded is False
    assert profile.events == 0
    assert profile.host_coverage == 0


def test_other_streams_cover_most_hosts(workspace: Workspace) -> None:
    assert workspace.profiles["win_security"].host_coverage == 1.0
    assert workspace.profiles["linux_auditd"].host_coverage == pytest.approx(0.95)
    assert workspace.profiles["web_proxy"].host_coverage == pytest.approx(0.90)


def test_subject_sid_only_exists_under_its_telemetry_name(workspace: Workspace) -> None:
    fill = workspace.profiles["win_security"].fill
    assert fill["subject.sid"] == 1.0
    assert "SubjectUserSid" not in fill


# --- generator -------------------------------------------------------------------------------


def test_generator_is_deterministic_and_seed_sensitive(tmp_path: Path) -> None:
    synth.generate(tmp_path / "a")
    synth.generate(tmp_path / "b")
    synth.generate(tmp_path / "c", seed=12)
    names = sorted(
        p.relative_to(tmp_path / "a") for p in (tmp_path / "a").rglob("*") if p.is_file()
    )
    assert len(names) == 7
    for name in names:
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert (tmp_path / "a/baseline.jsonl").read_bytes() != (
        tmp_path / "c/baseline.jsonl"
    ).read_bytes()


def test_generator_volume_is_about_twenty_thousand_events(data_dir: Path) -> None:
    total = sum(
        len(read_jsonl(p))
        for p in [*(data_dir / "telemetry").glob("*.jsonl"), data_dir / "baseline.jsonl"]
    )
    assert total == 20020
    assert len(read_jsonl(data_dir / "baseline.jsonl")) == 2000
    first = json.loads((data_dir / "baseline.jsonl").read_text().splitlines()[0])
    assert first["stream"] == "win_process"

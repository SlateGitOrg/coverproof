from __future__ import annotations

from typing import Any

import pytest
import yaml

from coverproof.registry import Asset, Inventory, parse_registry
from coverproof.rules import parse_rule
from coverproof.telemetry import profile_events
from coverproof.verdict import (
    BLIND,
    BROKEN,
    DEGRADED,
    NOISY,
    UNVALIDATED,
    VALIDATED,
    assess_rule,
    suggest,
)

REGISTRY = parse_registry(
    {
        "sources": [
            {
                "id": "proc",
                "match": {"product": "windows", "category": "process_creation"},
                "stream": "proc",
                "platform": "windows",
                "aliases": {"Image": "process.executable", "CommandLine": "process.command_line"},
            },
            {
                "id": "dns",
                "match": {"category": "dns"},
                "stream": "dns",
                "onboarded": False,
                "aliases": {"QueryName": "dns.question.name"},
            },
        ]
    },
    "fixture",
)
HOSTS = [f"H{i}" for i in range(10)]
INVENTORY = Inventory(
    tuple(Asset(h, "windows", "OU" if i < 5 else "Other") for i, h in enumerate(HOSTS))
)


def proc_event(
    host: str, image: str = "C:\\a\\x.exe", cmd: str | None = "x -run"
) -> dict[str, Any]:
    process: dict[str, Any] = {"executable": image}
    if cmd is not None:
        process["command_line"] = cmd
    return {"stream": "proc", "host": {"name": host}, "process": process}


def telemetry(hosts: list[str] = HOSTS, cmd_filled: int | None = None) -> list[dict[str, Any]]:
    """Ten events per host; ``cmd_filled`` of every ten carry a command line."""
    keep = 10 if cmd_filled is None else cmd_filled
    return [proc_event(h, cmd="x -run" if i < keep else None) for h in hosts for i in range(10)]


def make_rule(detection: dict, logsource: dict | None = None):
    return parse_rule(
        yaml.safe_load(
            yaml.safe_dump(
                {
                    "title": "Fixture",
                    "id": "FX-1",
                    "logsource": logsource
                    or {"product": "windows", "category": "process_creation"},
                    "detection": detection,
                    "tags": ["attack.t1059.001"],
                }
            )
        ),
        "fixture.yml",
    )


def run(rule, events=None, emulation=None, baseline=None):
    events = telemetry() if events is None else events
    proc_source = REGISTRY.sources[0]
    profiles = {
        "proc": profile_events(proc_source, events, INVENTORY),
        "dns": profile_events(REGISTRY.sources[1], [], INVENTORY),
    }
    emu = {"T1059.001": [proc_event("H0", cmd="x -evil")]} if emulation is None else emulation
    base = {"proc": [proc_event("H0")]} if baseline is None else baseline
    return assess_rule(rule, REGISTRY, profiles, emu, base)


SIMPLE = {"sel": {"CommandLine|contains": "-evil"}, "condition": "sel"}


def test_validated_when_everything_checks_out() -> None:
    verdict = run(make_rule(SIMPLE))
    assert verdict.status == VALIDATED
    assert verdict.score == 100.0
    assert verdict.reasons == ()


def test_blind_beats_broken_when_source_is_not_onboarded() -> None:
    rule = make_rule(
        {"sel": {"NoSuchField": "x"}, "condition": "sel"}, logsource={"category": "dns"}
    )
    verdict = run(rule)
    assert verdict.status == BLIND
    assert verdict.reasons[0].code == "source_not_onboarded"
    assert verdict.score == 0.0


def test_blind_when_logsource_is_not_in_the_registry() -> None:
    rule = make_rule(SIMPLE, logsource={"product": "macos", "category": "process_creation"})
    verdict = run(rule)
    assert verdict.status == BLIND
    assert verdict.reasons[0].code == "logsource_not_in_registry"


def test_blind_when_the_stream_emits_nothing() -> None:
    assert run(make_rule(SIMPLE), events=[]).reasons[0].code == "no_telemetry"


def test_broken_beats_unvalidated_and_suggests_the_nearest_field() -> None:
    rule = make_rule({"sel": {"CommandLines|contains": "-evil"}, "condition": "sel"})
    verdict = run(rule)
    assert verdict.status == BROKEN
    assert verdict.reasons[0].code == "field_absent"
    assert "CommandLines" in verdict.reasons[0].message
    assert "nearest field is alias CommandLine" in verdict.reasons[0].fix
    assert verdict.score == 0.0


def test_unvalidated_when_the_rule_never_fires_on_emulation() -> None:
    rule = make_rule({"sel": {"Image|endswith": "\\x"}, "condition": "sel"})
    verdict = run(rule, emulation={"T1059.001": [proc_event("H0")]})
    assert verdict.status == UNVALIDATED
    assert verdict.reasons[0].code == "no_fire_on_emulation"
    assert "nearest miss" in verdict.reasons[0].message


def test_unvalidated_without_an_emulation_sample_for_the_stream() -> None:
    verdict = run(make_rule(SIMPLE), emulation={})
    assert verdict.status == UNVALIDATED
    assert verdict.reasons[0].code == "no_emulation_sample"
    other_stream = {"T1059.001": [{"stream": "dns", "dns": {}}]}
    assert run(make_rule(SIMPLE), emulation=other_stream).status == UNVALIDATED


def test_noisy_when_the_rule_fires_on_the_baseline() -> None:
    rule = make_rule({"sel": {"Image|endswith": ".exe"}, "condition": "sel"})
    verdict = run(rule, emulation={"T1059.001": [proc_event("H0")]})
    assert verdict.status == NOISY
    assert verdict.reasons[0].code == "fires_on_baseline"
    assert "1 of 1 benign proc baseline events" in verdict.reasons[0].message


def test_unvalidated_beats_noisy() -> None:
    rule = make_rule({"sel": {"Image|endswith": ".exe"}, "condition": "sel"})
    verdict = run(rule, emulation={"T1059.001": [proc_event("H0", image="C:\\a\\x.dll")]})
    assert verdict.status == UNVALIDATED


def test_degraded_by_low_fill_scales_the_score() -> None:
    verdict = run(make_rule(SIMPLE), events=telemetry(cmd_filled=6))
    assert verdict.status == DEGRADED
    assert verdict.min_fill == pytest.approx(0.6)
    assert verdict.score == 60.0
    assert verdict.reasons[0].code == "low_fill"
    assert "60.0%" in verdict.reasons[0].message


def test_fill_threshold_is_strictly_below_ninety_percent() -> None:
    assert run(make_rule(SIMPLE), events=telemetry(cmd_filled=9)).status == VALIDATED
    assert run(make_rule(SIMPLE), events=telemetry(cmd_filled=8)).status == DEGRADED


def test_host_coverage_threshold_and_score() -> None:
    at_threshold = run(make_rule(SIMPLE), events=telemetry(HOSTS[:8]))
    assert at_threshold.status == VALIDATED
    assert at_threshold.score == 80.0
    below = run(make_rule(SIMPLE), events=telemetry(HOSTS[:7]))
    assert below.status == DEGRADED
    assert below.score == 70.0
    assert below.reasons[0].code == "low_host_coverage"
    assert "7 of 10 windows hosts" in below.reasons[0].message


def test_score_is_scaled_by_both_fill_and_coverage() -> None:
    verdict = run(make_rule(SIMPLE), events=telemetry(HOSTS[:5], cmd_filled=5))
    assert verdict.score == pytest.approx(100 * 0.5 * 0.5)


NEGATED = {
    "sel": {"CommandLine|contains": "-evil"},
    "filter": {"ParentCommandLine": "ok"},
    "condition": "sel and not filter",
}


def test_absent_field_under_not_is_a_reason_not_a_break() -> None:
    verdict = run(make_rule(NEGATED))
    assert verdict.status == VALIDATED
    assert [r.code for r in verdict.reasons] == ["negated_field_absent"]
    assert "can never exclude anything" in verdict.reasons[0].message


def test_absent_negated_field_surfaces_as_noise_on_the_baseline() -> None:
    baseline = {"proc": [proc_event("H0", cmd="x -evil")]}
    verdict = run(make_rule(NEGATED), baseline=baseline)
    assert verdict.status == NOISY
    assert [r.code for r in verdict.reasons] == ["fires_on_baseline", "negated_field_absent"]


def test_present_negated_field_is_included_in_the_fill_scaling() -> None:
    detection = {
        "sel": {"Image|endswith": ".exe"},
        "filter": {"CommandLine|contains": "-benign"},
        "condition": "sel and not filter",
    }
    verdict = run(
        make_rule(detection),
        events=telemetry(cmd_filled=5),
        emulation={"T1059.001": [proc_event("H0", cmd="x -evil")]},
        baseline={"proc": [proc_event("H0", cmd="x -benign")]},
    )
    assert verdict.status == DEGRADED
    assert verdict.min_fill == pytest.approx(0.5)


def test_suggest_matches_close_names_only() -> None:
    profile = profile_events(REGISTRY.sources[0], telemetry(), INVENTORY)
    source = REGISTRY.sources[0]
    assert suggest("Command_Line", source, profile) == "alias CommandLine"
    assert suggest("process.executable", source, profile) == "path process.executable"
    assert suggest("Zzzz", source, profile) is None


def test_verdict_dict_is_json_ready() -> None:
    payload = run(make_rule(SIMPLE), events=telemetry(cmd_filled=6)).to_dict()
    assert payload["status"] == DEGRADED
    assert payload["min_fill"] == 0.6
    assert set(payload["reasons"][0]) == {"code", "message", "fix"}

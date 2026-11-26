from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from coverproof.cli import app

from .conftest import EMULATION, GOLDEN, REGISTRY, RULES, squash

runner = CliRunner()


@pytest.fixture(scope="module")
def args(data_dir: Path) -> list[str]:
    return [
        "--rules",
        str(RULES),
        "--emulation",
        str(EMULATION),
        "--registry",
        str(REGISTRY),
        "--data",
        str(data_dir),
    ]


def invoke(command: str, extra: list[str]):
    return runner.invoke(app, [command, *extra])


def test_assess_prints_the_tactic_table_and_summary(args: list[str]) -> None:
    result = invoke("assess", args)
    assert result.exit_code == 0
    text = squash(result.output)
    assert "| Tactic | Techniques | Paper | Validated | Degraded |" in text
    assert "| Total | 30 | 18 | 10 | 3 | 1 | 1 | 1 | 2 | 60% | 38% |" in text
    assert "Effective: 10 validated, 3 degraded, 2 blind, 1 broken, 1 unvalidated, 1 noisy." in text
    assert "| Defense Evasion | 3 | 3 | 1 | 1 | 1 | 0 | 0 | 0 | 100% | 55% |" in text


def test_assess_twice_gives_identical_output(args: list[str]) -> None:
    assert invoke("assess", args).output == invoke("assess", args).output
    assert invoke("assess", [*args, "--json"]).output == invoke("assess", [*args, "--json"]).output


def test_assess_json_is_sorted_by_technique_then_rule(args: list[str]) -> None:
    payload = json.loads(invoke("assess", [*args, "--json"]).output)
    keys = [(r["technique"], r["rule_id"]) for r in payload["rules"]]
    assert keys == sorted(keys)
    assert payload["totals"]["paper"] == 18
    assert payload["totals"]["validated"] == 10
    assert payload["totals"]["blind"] == 2


def test_layer_command_writes_the_golden_file(args: list[str], tmp_path: Path) -> None:
    out = tmp_path / "nested" / "layer.json"
    result = invoke("layer", [*args, "--out", str(out)])
    assert result.exit_code == 0
    assert out.read_bytes() == (GOLDEN / "layer.json").read_bytes()
    assert invoke("layer", args).output.encode() == out.read_bytes()


def test_gaps_names_the_blocking_reason_and_the_fix(args: list[str]) -> None:
    text = squash(invoke("gaps", args).output)
    assert "## T1003.001 LSASS Memory (credential-access): degraded, effective score 55.0" in text
    assert (
        "Fix: Enable collection of process.command_line on win_process hosts in OU Stores" in text
    )
    assert "## T1071.004 DNS (command-and-control): blind" in text
    assert "Fix: Onboard category=dns (rule reads QueryName)" in text
    assert "Fix: Correct the rule: nearest field is alias ParentImage" in text
    assert "Fix: Map SubjectUserSid to subject.sid in the registry aliases" in text
    assert "T1059 Command and Scripting Interpreter: partial, 2 of 3" in text
    assert "not covered: T1059.003 Windows Command Shell" in text


def test_validated_techniques_are_not_listed_as_gaps(args: list[str]) -> None:
    text = invoke("gaps", args).output
    assert "T1105 Ingress Tool Transfer (command-and-control):" not in text
    assert "T1110.001 Password Guessing (credential-access):" not in text


def test_profile_table_and_json(data_dir: Path) -> None:
    base = ["--registry", str(REGISTRY), "--data", str(data_dir)]
    table = squash(invoke("profile", base).output)
    assert (
        "| win_process | yes | 6000 | 100/100 | 1.00 | process.command_line 55.0% (Stores 0.0%) |"
        in table
    )
    assert "| dns | no | 0 | 0/120 | 0.00 | - |" in table
    streams = {p["stream"]: p for p in json.loads(invoke("profile", [*base, "--json"]).output)}
    assert streams["win_process"]["fill_by_ou"]["process.command_line"]["Stores"] == 0.0
    assert streams["win_powershell"]["host_coverage"] == 0.7
    assert streams["dns"]["host_coverage"] == 0


def test_unsupported_rule_exits_with_a_clear_error(args: list[str], tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(RULES, rules)
    (rules / "cp-099-bad.yml").write_text(
        "title: Bad\nid: CP-099\nlogsource: {product: windows}\n"
        "detection:\n  sel:\n    Image|base64: x\n  condition: sel\ntags: [attack.t1105]\n"
    )
    patched = [str(rules) if a == str(RULES) else a for a in args]
    result = invoke("assess", patched)
    assert result.exit_code == 2
    assert "CP-099" in result.output
    assert "unsupported modifier 'base64'" in result.output


def test_missing_telemetry_points_at_the_generator(args: list[str], tmp_path: Path) -> None:
    patched = [*args[:-1], str(tmp_path)]  # --data is the last option
    result = invoke("assess", patched)
    assert result.exit_code == 2
    assert "python -m coverproof.synth" in result.output


def test_help_lists_the_four_commands() -> None:
    text = squash(runner.invoke(app, ["--help"]).output)
    for command in ("profile", "assess", "layer", "gaps"):
        assert command in text

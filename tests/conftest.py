from __future__ import annotations

import re
from pathlib import Path

import pytest

from coverproof import synth
from coverproof.pipeline import Assessment, Workspace, assess, load_workspace

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
EMULATION = ROOT / "emulation"
REGISTRY = ROOT / "registry.yml"
GOLDEN = Path(__file__).resolve().parent / "golden"

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def squash(text: str) -> str:
    """Strip ANSI codes and collapse whitespace so CLI assertions survive any terminal."""
    return " ".join(_ANSI.sub("", text).split())


@pytest.fixture(scope="session")
def data_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("telemetry")
    synth.generate(out)
    return out


@pytest.fixture(scope="session")
def workspace(data_dir: Path) -> Workspace:
    return load_workspace(RULES, EMULATION, REGISTRY, data_dir)


@pytest.fixture(scope="session")
def assessment(workspace: Workspace) -> Assessment:
    return assess(workspace)


@pytest.fixture(scope="session")
def verdicts(assessment: Assessment) -> dict:
    return {v.rule_id: v for v in assessment.verdicts}

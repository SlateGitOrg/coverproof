"""End-to-end checks against the seeded telemetry, the 30 bundled rules and the emulation samples.

The expected table below was derived by hand from the planted conditions, not copied from output:

* ``process.command_line`` fill is 0.55 (OU Stores, 45 of 100 Windows hosts, logs none);
* ``process.parent.executable`` fill is 0.95, ``user_agent.original`` fill is 0.95;
* host coverage: script block 70/100 = 0.70, auditd 19/20 = 0.95, proxy 108/120 = 0.90, others 1.0;
* score = 100 x min field fill x host coverage of the best rule of the technique.
"""

from __future__ import annotations

import json

import pytest

from coverproof.attack import totals
from coverproof.matcher import evaluate
from coverproof.pipeline import Assessment, Workspace, assess

from .conftest import GOLDEN

EXPECTED_TECHNIQUES = {
    # technique: (status, score, deciding rule)
    "T1003.001": ("degraded", 55.0, "CP-020"),  # CommandLine 0.55 x coverage 1.0
    "T1021.001": ("noisy", 0.0, "CP-029"),  # exclusion on SubjectUserSid never excludes
    "T1027": ("unvalidated", 0.0, "CP-028"),  # endswith '\powershell' lacks .exe
    "T1047": ("broken", 0.0, "CP-027"),  # reads ParentImagePath, which does not exist
    "T1053.003": ("validated", 95.0, "CP-006"),  # auditd coverage 0.95
    "T1053.005": ("degraded", 55.0, "CP-022"),  # CommandLine 0.55
    "T1059.001": ("validated", 95.0, "CP-001"),  # ParentImage 0.95; CP-002 is capped at 70
    "T1059.004": ("validated", 95.0, "CP-004"),  # auditd coverage 0.95
    "T1070.001": ("degraded", 70.0, "CP-023"),  # script block coverage 0.70 beats CommandLine 0.55
    "T1071.001": ("validated", 90.0, "CP-014"),  # proxy coverage 0.90 (CP-013 is 0.95 x 0.90)
    "T1071.004": ("blind", 0.0, "CP-025"),  # DNS not onboarded
    "T1105": ("validated", 95.0, "CP-016"),  # auditd 0.95 beats proxy 0.90
    "T1110.001": ("validated", 100.0, "CP-010"),  # full fill, full coverage
    "T1218.011": ("validated", 95.0, "CP-018"),  # ParentImage 0.95; CP-019 is capped at 55
    "T1548.003": ("validated", 95.0, "CP-008"),  # auditd coverage 0.95
    "T1550.002": ("validated", 100.0, "CP-012"),  # full fill, full coverage
    "T1567": ("validated", 90.0, "CP-017"),  # proxy coverage 0.90
    "T1572": ("blind", 0.0, "CP-026"),  # DNS not onboarded
}

EXPECTED_RULE_STATUS = {
    "CP-027": "broken",
    "CP-028": "unvalidated",
    "CP-029": "noisy",
    "CP-025": "blind",
    "CP-026": "blind",
    "CP-002": "degraded",
    "CP-003": "degraded",
    "CP-020": "degraded",
    "CP-022": "degraded",
    "CP-024": "degraded",
    "CP-019": "degraded",
}


def test_every_planted_rule_gets_its_expected_verdict(verdicts) -> None:
    for rule_id, status in EXPECTED_RULE_STATUS.items():
        assert verdicts[rule_id].status == status, rule_id


def test_at_least_ten_rules_are_validated(verdicts) -> None:
    validated = sorted(v.rule_id for v in verdicts.values() if v.status == "validated")
    assert len(validated) >= 10
    assert len(verdicts) == 30


def test_rule_scores_follow_the_formula(verdicts) -> None:
    assert verdicts["CP-013"].score == pytest.approx(100 * 0.95 * 0.90)
    assert verdicts["CP-002"].score == pytest.approx(70.0)
    assert verdicts["CP-003"].score == pytest.approx(55.0)
    assert verdicts["CP-012"].score == 100.0
    for rule_id in ("CP-025", "CP-027", "CP-028", "CP-029"):
        assert verdicts[rule_id].score == 0.0


def test_blocking_reasons_name_the_field_or_source(verdicts) -> None:
    assert "ParentImagePath" in verdicts["CP-027"].reasons[0].message
    assert "not onboarded" in verdicts["CP-025"].reasons[0].message
    assert "nearest miss" in verdicts["CP-028"].reasons[0].message
    codes = [r.code for r in verdicts["CP-029"].reasons]
    assert codes == ["fires_on_baseline", "negated_field_absent"]
    assert "SubjectUserSid" in verdicts["CP-029"].reasons[1].message
    assert "subject.sid" in verdicts["CP-029"].reasons[1].fix
    assert "OU Stores" in verdicts["CP-020"].reasons[0].fix


def test_the_noisy_rule_fires_on_the_benign_baseline(workspace: Workspace) -> None:
    rule = next(r for r in workspace.rules if r.id == "CP-029")
    source = workspace.registry.find(rule.logsource)
    baseline = workspace.baseline[source.stream]
    hits = [e for e in baseline if evaluate(rule, e, source.aliases)]
    assert len(hits) > 0
    assert all(h["logon"]["type"] == 10 and h["subject"]["sid"].endswith("-1107") for h in hits)
    # With the alias the exclusion needs, the same rule is silent on the same baseline.
    fixed = dict(source.aliases, SubjectUserSid="subject.sid")
    assert not any(evaluate(rule, e, fixed) for e in baseline)


def test_the_unvalidated_rule_would_fire_with_the_exe_suffix(workspace: Workspace) -> None:
    rule = next(r for r in workspace.rules if r.id == "CP-028")
    source = workspace.registry.find(rule.logsource)
    samples = [e for e in workspace.emulation["T1027"] if e["stream"] == source.stream]
    assert len(samples) == 3
    assert not any(evaluate(rule, e, source.aliases) for e in samples)


def test_every_technique_matches_the_hand_derived_table(assessment: Assessment) -> None:
    tagged = {r.technique.id: r for r in assessment.techniques if r.paper}
    assert set(tagged) == set(EXPECTED_TECHNIQUES)
    for technique, (status, score, rule_id) in EXPECTED_TECHNIQUES.items():
        result = tagged[technique]
        assert (result.status, result.score, result.best.rule_id) == (status, score, rule_id), (
            technique
        )


def test_paper_and_effective_totals(assessment: Assessment) -> None:
    t = totals(assessment.techniques)
    assert t.paper == 18
    assert t.by_status == {
        "validated": 10,
        "degraded": 3,
        "unvalidated": 1,
        "noisy": 1,
        "broken": 1,
        "blind": 2,
    }
    assert sum(t.by_status.values()) == t.paper


def test_tactic_breakdown_adds_up_to_the_totals(assessment: Assessment, workspace) -> None:
    per_tactic = [totals(assessment.techniques, tid) for tid, _ in workspace.catalog.tactics]
    assert sum(t.paper for t in per_tactic) == 18
    assert sum(t.assessable for t in per_tactic) == totals(assessment.techniques).assessable
    execution = totals(assessment.techniques, "execution")
    assert (execution.paper, execution.by_status["validated"], execution.by_status["broken"]) == (
        3,
        2,
        1,
    )


def test_partial_parent_is_never_reported_as_covered(assessment: Assessment) -> None:
    results = {r.technique.id: r for r in assessment.techniques}
    assert results["T1059.001"].status == "validated"
    assert results["T1059.003"].score == 0.0
    assert results["T1059"].rollup == "partial"
    assert results["T1071"].rollup == "partial"  # DNS child is blind
    assert results["T1550"].rollup == "covered"


def test_assess_is_repeatable_and_sorted(workspace: Workspace) -> None:
    first, second = assess(workspace), assess(workspace)
    assert [v.to_dict() for v in first.verdicts] == [v.to_dict() for v in second.verdicts]
    keys = [(v.technique, v.rule_id) for v in first.verdicts]
    assert keys == sorted(keys)
    assert [r.technique.id for r in first.techniques] == sorted(
        r.technique.id for r in first.techniques
    )


def test_every_rule_with_emulation_has_three_to_ten_events(workspace: Workspace) -> None:
    assert len(workspace.emulation) == 18
    for technique, events in workspace.emulation.items():
        assert 3 <= len(events) <= 10, technique
        assert all("stream" in e for e in events)
    assert len(workspace.baseline["win_process"]) == 600
    assert sum(len(v) for v in workspace.baseline.values()) == 2000


def test_layer_matches_the_committed_golden_file_byte_for_byte(
    assessment: Assessment, workspace: Workspace
) -> None:
    from coverproof import report

    text = report.render_layer(report.navigator_layer(assessment.techniques, workspace.catalog))
    golden = (GOLDEN / "layer.json").read_bytes()
    assert text.encode("utf-8") == golden


def test_layer_has_the_required_keys_and_bounded_scores() -> None:
    layer = json.loads((GOLDEN / "layer.json").read_text(encoding="utf-8"))
    assert {"name", "versions", "domain", "techniques"} <= set(layer)
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    assert layer["techniques"]
    for entry in layer["techniques"]:
        assert {"techniqueID", "score", "comment"} <= set(entry)
        assert 0 <= entry["score"] <= 100
        assert entry["comment"]
    ids = [e["techniqueID"] for e in layer["techniques"]]
    assert ids == sorted(ids)
    by_id = {e["techniqueID"]: e for e in layer["techniques"]}
    assert by_id["T1021.001"]["score"] == 0
    assert by_id["T1021.001"]["comment"].startswith("noisy (CP-029)")
    assert by_id["T1105"]["score"] == 95

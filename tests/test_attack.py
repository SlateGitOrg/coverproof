from __future__ import annotations

import json
from pathlib import Path

import pytest

from coverproof.attack import COVERED, PARTIAL, UNCOVERED, load_catalog, score_techniques, totals
from coverproof.verdict import BLIND, DEGRADED, NOISY, VALIDATED, RuleVerdict


def verdict(rule_id: str, technique: str, status: str, score: float) -> RuleVerdict:
    return RuleVerdict(rule_id, "t", technique, status, score, None, None, ())


@pytest.fixture(scope="module")
def catalog():
    return load_catalog()


def by_id(results):
    return {r.technique.id: r for r in results}


def test_bundled_catalog_is_a_forty_technique_subset(catalog) -> None:
    assert 40 <= len(catalog.techniques) <= 45
    parents = {t.parent for t in catalog.techniques.values() if t.parent}
    assert {"T1059", "T1550", "T1071"} <= parents
    assert catalog.techniques["T1059.001"].name == "PowerShell"
    assert catalog.techniques["T1059.001"].parent == "T1059"
    assert [tid for tid, _ in catalog.tactics][:2] == ["initial-access", "execution"]


def test_catalog_validation_rejects_unknown_parent(tmp_path: Path) -> None:
    path = tmp_path / "a.json"
    path.write_text(
        json.dumps(
            {
                "attack_version": "1",
                "tactics": [{"id": "x", "name": "X"}],
                "techniques": [{"id": "T1.001", "name": "n", "tactic": "x", "parent": "T1"}],
            }
        )
    )
    with pytest.raises(ValueError, match="unknown parent"):
        load_catalog(path)


def test_technique_score_is_the_max_over_its_rules(catalog) -> None:
    results = by_id(
        score_techniques(
            catalog,
            [
                verdict("A", "T1105", DEGRADED, 40.0),
                verdict("B", "T1105", VALIDATED, 90.0),
                verdict("C", "T1105", NOISY, 0.0),
            ],
        )
    )
    assert results["T1105"].score == 90.0
    assert results["T1105"].status == VALIDATED
    assert results["T1105"].best.rule_id == "B"


def test_status_prefers_a_usable_rule_over_a_blocked_one(catalog) -> None:
    results = by_id(
        score_techniques(
            catalog,
            [verdict("A", "T1105", BLIND, 0.0), verdict("B", "T1105", DEGRADED, 30.0)],
        )
    )
    assert results["T1105"].status == DEGRADED


def test_parent_is_partial_when_only_some_subtechniques_are_covered(catalog) -> None:
    results = by_id(score_techniques(catalog, [verdict("A", "T1059.001", VALIDATED, 95.0)]))
    parent = results["T1059"]
    assert catalog.children("T1059")[0].id == "T1059.001"
    assert len(parent.children) == 3
    assert parent.covered_children == 1
    assert parent.rollup == PARTIAL
    assert results["T1059.003"].score == 0.0
    assert not results["T1059"].paper


def test_parent_is_covered_only_when_every_listed_subtechnique_is(catalog) -> None:
    rules = [
        verdict("A", "T1059.001", VALIDATED, 95.0),
        verdict("B", "T1059.003", DEGRADED, 55.0),
        verdict("C", "T1059.004", VALIDATED, 95.0),
    ]
    assert by_id(score_techniques(catalog, rules))["T1059"].rollup == COVERED


def test_blocked_subtechniques_do_not_cover_their_parent(catalog) -> None:
    results = by_id(score_techniques(catalog, [verdict("A", "T1059.001", NOISY, 0.0)]))
    assert results["T1059"].rollup == UNCOVERED


def test_parent_score_averages_children_when_it_has_no_rule(catalog) -> None:
    rules = [verdict("A", "T1110.001", VALIDATED, 100.0)]
    results = by_id(score_techniques(catalog, rules))
    assert results["T1110"].score == 50.0  # one of two listed sub-techniques at 100


def test_rule_on_a_parent_counts_as_its_own_coverage(catalog) -> None:
    results = by_id(score_techniques(catalog, [verdict("A", "T1059", VALIDATED, 80.0)]))
    assert results["T1059"].rollup == COVERED
    assert results["T1059"].score == 80.0
    assert results["T1059"].paper


def test_rule_tagged_outside_the_subset_is_an_error(catalog) -> None:
    with pytest.raises(ValueError, match="not in the bundled ATT&CK subset"):
        score_techniques(catalog, [verdict("A", "T9999", VALIDATED, 1.0)])


def test_totals_count_only_assessable_techniques(catalog) -> None:
    results = score_techniques(
        catalog, [verdict("A", "T1059.001", VALIDATED, 95.0), verdict("B", "T1105", BLIND, 0.0)]
    )
    t = totals(results)
    assert t.paper == 2
    assert t.by_status[VALIDATED] == 1 and t.by_status[BLIND] == 1
    # parents without rules (T1059, T1110, ...) are rollups, not extra techniques
    assert t.assessable == sum(1 for r in results if not r.children or r.paper)
    assert totals(results, "execution").paper == 1


def test_technique_score_and_status_come_from_the_same_rule(catalog) -> None:
    results = by_id(
        score_techniques(
            catalog,
            [
                verdict("R1", "T1059.001", VALIDATED, 72.0),
                verdict("R2", "T1059.001", DEGRADED, 89.0),
            ],
        )
    )
    result = results["T1059.001"]
    assert result.best.rule_id == "R2"
    assert (result.status, result.score) == (DEGRADED, 89.0)


def test_parent_with_own_covered_rule_is_covered_despite_uncovered_children(catalog) -> None:
    results = by_id(score_techniques(catalog, [verdict("R1", "T1059", VALIDATED, 80.0)]))
    assert results["T1059"].rollup == COVERED


def test_summary_line_states_paper_count_against_the_subset(catalog) -> None:
    from coverproof.report import summary_line

    results = score_techniques(catalog, [verdict("R1", "T1059.001", VALIDATED, 80.0)])
    assert summary_line(results).startswith(
        f"Paper: 1 of {totals(results).assessable} techniques in the subset have a tagged rule"
    )

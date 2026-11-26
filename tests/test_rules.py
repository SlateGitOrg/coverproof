from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from coverproof.rules import (
    And,
    Not,
    Or,
    Quantified,
    Ref,
    RuleError,
    load_rules,
    parse_condition,
    parse_rule,
)

from .conftest import RULES


def rule_text(detection: str, tags: str = "attack.t1059.001", extra: str = "") -> dict:
    text = f"""
title: Fixture
id: FX-1
logsource: {{product: windows, category: process_creation}}
detection:
{detection}
tags: [{tags}]
{extra}
"""
    return yaml.safe_load(text)


SELECTION = "  sel:\n    Image|endswith: '.exe'\n  condition: sel"


def test_bundled_rules_all_load() -> None:
    rules = load_rules(RULES)
    assert len(rules) == 30
    assert len({r.technique for r in rules}) == 18
    assert [r.id for r in rules] == sorted(r.id for r in rules)


def test_condition_grammar_precedence() -> None:
    names = ["a", "b", "c"]
    # not binds tighter than and, and tighter than or
    node = parse_condition("a or b and not c", names)
    assert node == Or((Ref("a"), And((Ref("b"), Not(Ref("c"))))))


def test_condition_parentheses_override_precedence() -> None:
    node = parse_condition("(a or b) and c", ["a", "b", "c"])
    assert node == And((Or((Ref("a"), Ref("b"))), Ref("c")))


def test_quantifiers_expand_to_matching_selections() -> None:
    names = ["sel_a", "sel_b", "filter"]
    assert parse_condition("1 of sel*", names) == Quantified("any", "sel*", ("sel_a", "sel_b"))
    assert parse_condition("all of them", names) == Quantified("all", "them", tuple(names))
    assert parse_condition("1 of them", names) == Quantified("any", "them", tuple(names))


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("sel | count() > 3", "aggregation"),
        ("2 of them", "quantifier"),
        ("sel and", "unexpected end"),
        ("(sel", "missing closing parenthesis"),
        ("sel or other", "unknown selection 'other'"),
        ("1 of nothing*", "matches no selection"),
        ("", "empty condition"),
    ],
)
def test_condition_errors_name_the_problem(condition: str, message: str) -> None:
    with pytest.raises(RuleError, match=message):
        parse_condition(condition, ["sel"], "rule 'FX-1' (x.yml)")


def test_unsupported_modifier_names_rule_and_construct() -> None:
    data = rule_text("  sel:\n    CommandLine|base64offset|contains: x\n  condition: sel")
    with pytest.raises(RuleError) as caught:
        parse_rule(data, "fixture.yml")
    assert "FX-1" in str(caught.value)
    assert "unsupported modifier 'base64offset'" in str(caught.value)


@pytest.mark.parametrize(
    ("detection", "construct"),
    [
        ("  sel:\n    Image: '*.exe'\n  condition: sel", "wildcard in plain value"),
        ("  sel:\n    Image: null\n  condition: sel", "null value"),
        ("  sel: ['mimikatz']\n  condition: sel", "keyword lists"),
        ("  sel:\n    Image: a\n  timeframe: 5m\n  condition: sel", "timeframe"),
        ("  sel:\n    Image: a\n  condition: [sel]", "single string"),
        ("  sel:\n    Image|contains|re: a\n  condition: sel", "combines two modifiers"),
    ],
)
def test_unsupported_constructs_are_rejected(detection: str, construct: str) -> None:
    with pytest.raises(RuleError, match=construct) as caught:
        parse_rule(rule_text(detection), "fixture.yml")
    assert "FX-1" in str(caught.value)


def test_invalid_regex_is_reported() -> None:
    data = rule_text("  sel:\n    Image|re: '(unclosed'\n  condition: sel")
    with pytest.raises(RuleError, match="invalid regular expression"):
        parse_rule(data, "fixture.yml")


def test_exactly_one_technique_tag_is_required() -> None:
    with pytest.raises(RuleError, match="exactly one attack.tNNNN tag, found 0"):
        parse_rule(rule_text(SELECTION, tags="attack.execution"), "f.yml")
    with pytest.raises(RuleError, match="found 2"):
        parse_rule(rule_text(SELECTION, tags="attack.t1059.001, attack.t1105"), "f.yml")


def test_duplicate_rule_ids_are_rejected(tmp_path: Path) -> None:
    for name in ("a.yml", "b.yml"):
        (tmp_path / name).write_text(
            yaml.safe_dump(rule_text(SELECTION)),
            encoding="utf-8",
        )
    with pytest.raises(RuleError, match="duplicate rule id 'FX-1'"):
        load_rules(tmp_path)


def test_technique_tag_is_normalised() -> None:
    rule = parse_rule(rule_text(SELECTION, tags="attack.execution, attack.t1059.001"), "f.yml")
    assert rule.technique == "T1059.001"


# --- field extraction ------------------------------------------------------------------------


def _fields(rule_id: str):
    rule = next(r for r in load_rules(RULES) if r.id == rule_id)
    return set(rule.fields.all), set(rule.fields.negated_only)


@pytest.mark.parametrize(
    ("rule_id", "all_fields", "negated_only"),
    [
        ("CP-001", {"Image", "ParentImage"}, set()),
        ("CP-009", {"Image", "CommandLine"}, set()),
        ("CP-010", {"EventID", "SubStatus", "IpAddress"}, {"IpAddress"}),
        ("CP-029", {"EventID", "LogonType", "SubjectUserSid"}, {"SubjectUserSid"}),
        ("CP-024", {"Image", "CommandLine"}, set()),
    ],
)
def test_field_extraction_exact_sets(rule_id: str, all_fields: set, negated_only: set) -> None:
    assert _fields(rule_id) == (all_fields, negated_only)


def test_field_read_in_both_positions_is_not_negated_only() -> None:
    detection = (
        "  sel:\n    Image|endswith: '.exe'\n"
        "  exclude:\n    Image|endswith: 'safe.exe'\n    User: root\n"
        "  condition: sel and not exclude"
    )
    rule = parse_rule(rule_text(detection), "f.yml")
    assert rule.fields.all == {"Image", "User"}
    assert rule.fields.negated_only == {"User"}
    assert rule.fields.positive == {"Image"}


def test_double_negation_counts_as_positive_read() -> None:
    detection = "  sel:\n    Image: a\n  condition: not not sel"
    rule = parse_rule(rule_text(detection), "f.yml")
    assert rule.fields.negated_only == frozenset()


def test_quantified_negation_marks_every_expanded_selection() -> None:
    detection = (
        "  sel:\n    Image: a\n  f_one:\n    User: u\n  f_two:\n    Host: h\n"
        "  condition: sel and not 1 of f_*"
    )
    rule = parse_rule(rule_text(detection), "f.yml")
    assert rule.fields.negated_only == {"User", "Host"}

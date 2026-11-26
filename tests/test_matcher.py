from __future__ import annotations

import yaml
from hypothesis import given
from hypothesis import strategies as st

from coverproof.matcher import closest_miss, evaluate, lookup
from coverproof.rules import parse_rule


def make(detection: dict) -> object:
    return parse_rule(
        yaml.safe_load(
            yaml.safe_dump(
                {
                    "title": "Fixture",
                    "id": "FX-1",
                    "logsource": {"product": "windows"},
                    "detection": detection,
                    "tags": ["attack.t1059.001"],
                }
            )
        ),
        "fixture.yml",
    )


# Image, User, Host, Port of twelve crafted events.
EVENTS = [
    {"Image": "a.exe", "User": "admin", "Host": "x", "Port": 80},  # e1
    {"Image": "a.exe", "User": "bob", "Host": "x", "Port": 22},  # e2
    {"Image": "a.sh", "User": "admin", "Host": "jump", "Port": 80},  # e3
    {"Image": "a.sh", "User": "bob", "Host": "x", "Port": 80},  # e4
    {"Image": "a.exe", "User": "admin", "Host": "jump", "Port": 22},  # e5
    {"Image": "a.exe", "User": "bob", "Host": "jump", "Port": 80},  # e6
    {"Image": "a.sh", "User": "admin", "Host": "x", "Port": 22},  # e7
    {"User": "admin", "Host": "x", "Port": 80},  # e8: no Image
    {"Image": "B.EXE", "User": "ADMIN", "Host": "X", "Port": 80},  # e9: upper case
    {"Image": "a.exe", "User": "admin"},  # e10: no Host, no Port
    {},  # e11
    {"Image": "a.sh", "User": "bob", "Host": "JUMP", "Port": 22},  # e12
]

SEL_A = {"Image|endswith": ".exe"}
SEL_B = {"User": "admin"}
FILTER = {"Host": "jump"}
SEL_C = {"Port": 22}


def truth(expected: str) -> list[bool]:
    return [c == "T" for c in expected]


def results(rule, events=EVENTS) -> list[bool]:
    return [evaluate(rule, e) for e in events]


def test_one_of_glob_and_not_filter_truth_table() -> None:
    rule = make(
        {"sel_a": SEL_A, "sel_b": SEL_B, "filter": FILTER, "condition": "1 of sel* and not filter"}
    )
    #                    e1 e2 e3 e4 e5 e6 e7 e8 e9 e10 e11 e12
    assert results(rule) == truth("TTFFFFTTTTFF")


def test_all_of_them_truth_table() -> None:
    rule = make({"sel_a": SEL_A, "sel_b": SEL_B, "condition": "all of them"})
    assert results(rule) == truth("TFFFTFFFTTFF")


def test_nested_parentheses_truth_table() -> None:
    rule = make(
        {
            "sel_a": SEL_A,
            "sel_b": SEL_B,
            "filter": FILTER,
            "sel_c": SEL_C,
            "condition": "(sel_a or sel_b) and not (filter or sel_c)",
        }
    )
    assert results(rule) == truth("TFFFFFFTTTFF")


def test_missing_field_never_matches_a_selection() -> None:
    rule = make({"sel": {"Host": "jump"}, "condition": "sel"})
    assert evaluate(rule, {"User": "admin"}) is False
    negated = make({"sel": {"Host": "jump"}, "condition": "not sel"})
    assert evaluate(negated, {"User": "admin"}) is True


def test_null_and_empty_values_do_not_match() -> None:
    rule = make({"sel": {"Image|endswith": ".exe"}, "condition": "sel"})
    assert evaluate(rule, {"Image": None}) is False
    assert evaluate(rule, {"Image": ""}) is False


# --- modifier semantics ----------------------------------------------------------------------


def one(selection: dict, event: dict, aliases: dict | None = None) -> bool:
    return evaluate(make({"sel": selection, "condition": "sel"}), event, aliases)


def test_contains_all_requires_every_value() -> None:
    sel = {"CommandLine|contains|all": ["-nop", "hidden"]}
    assert one(sel, {"CommandLine": "powershell -NoP -W Hidden"}) is True
    assert one(sel, {"CommandLine": "powershell -nop"}) is False


def test_contains_alone_is_an_or_over_values() -> None:
    sel = {"CommandLine|contains": ["-nop", "hidden"]}
    assert one(sel, {"CommandLine": "powershell -nop"}) is True
    assert one(sel, {"CommandLine": "powershell"}) is False


def test_startswith_and_endswith() -> None:
    assert one({"P|startswith": "C:\\Win"}, {"P": "c:\\windows\\x.exe"}) is True
    assert one({"P|startswith": "C:\\Win"}, {"P": "d:\\c:\\windows"}) is False
    assert one({"P|endswith": ".exe"}, {"P": "C:\\X\\A.EXE"}) is True
    assert one({"P|endswith": ".exe"}, {"P": "a.exe.txt"}) is False


def test_regex_uses_search_semantics_and_ignores_case() -> None:
    sel = {"Path|re": r"^/(api|v\d)/beacon/[0-9a-f]{8,}"}
    assert one(sel, {"Path": "/API/beacon/DEADBEEF01"}) is True
    assert one(sel, {"Path": "/api/beacon/dead"}) is False
    assert one({"Path|re": r"beacon"}, {"Path": "/x/beacon/y"}) is True


def test_plain_equality_is_case_insensitive_and_exact() -> None:
    assert one({"User": "Admin"}, {"User": "aDMIN"}) is True
    assert one({"User": "admin"}, {"User": "administrator"}) is False


def test_numbers_and_lists_compare_as_text() -> None:
    assert one({"LogonType": 10}, {"LogonType": 10}) is True
    assert one({"LogonType": 10}, {"LogonType": 3}) is False
    assert one({"Tag": "red"}, {"Tag": ["blue", "Red"]}) is True


def test_aliases_redirect_to_dotted_paths() -> None:
    event = {"process": {"executable": "C:\\x\\a.exe"}}
    aliases = {"Image": "process.executable"}
    assert one({"Image|endswith": ".exe"}, event, aliases) is True
    assert one({"Image|endswith": ".exe"}, event) is False


def test_lookup_prefers_literal_dotted_keys() -> None:
    assert lookup({"a.b": 1, "a": {"b": 2}}, "a.b") == (True, 1)
    assert lookup({"a": {"b": 2}}, "a.b") == (True, 2)
    assert lookup({"a": {"b": 2}}, "a.c") == (False, None)


def test_closest_miss_names_the_failing_test() -> None:
    rule = make({"sel": {"Image|endswith": "\\powershell"}, "condition": "sel"})
    notes = closest_miss(rule, [{"Image": "C:\\ps\\powershell.exe"}])
    assert len(notes) == 1
    assert "Image|endswith" in notes[0]
    assert "powershell.exe" in notes[0]


# --- properties ------------------------------------------------------------------------------

TEXT = st.text(alphabet="abcXYZ-./ ", min_size=0, max_size=12)


@given(value=st.text(alphabet="abcXYZ-./", min_size=1, max_size=5), haystack=TEXT)
def test_contains_matches_python_substring(value: str, haystack: str) -> None:
    rule = make({"sel": {"F|contains": value}, "condition": "sel"})
    assert evaluate(rule, {"F": haystack}) == (value.lower() in haystack.lower())


@given(value=st.text(alphabet="abcXYZ", min_size=1, max_size=4), haystack=TEXT)
def test_startswith_and_endswith_match_python(value: str, haystack: str) -> None:
    starts = make({"sel": {"F|startswith": value}, "condition": "sel"})
    ends = make({"sel": {"F|endswith": value}, "condition": "sel"})
    assert evaluate(starts, {"F": haystack}) == haystack.lower().startswith(value.lower())
    assert evaluate(ends, {"F": haystack}) == haystack.lower().endswith(value.lower())


@given(
    a=st.booleans(),
    b=st.booleans(),
    c=st.booleans(),
    shape=st.sampled_from(
        [
            ("a and b or c", lambda a, b, c: (a and b) or c),
            ("a or b and c", lambda a, b, c: a or (b and c)),
            ("not a and b", lambda a, b, c: (not a) and b),
            ("not (a or b) or c", lambda a, b, c: (not (a or b)) or c),
            ("(a or b) and not c", lambda a, b, c: (a or b) and not c),
            ("not not a", lambda a, b, c: a),
        ]
    ),
)
def test_condition_evaluation_matches_python_logic(a: bool, b: bool, c: bool, shape) -> None:
    text, expected = shape
    rule = make(
        {
            "a": {"A": "1"},
            "b": {"B": "1"},
            "c": {"C": "1"},
            "condition": text,
        }
    )
    event = {k: "1" for k, on in (("A", a), ("B", b), ("C", c)) if on}
    assert evaluate(rule, event) == expected(a, b, c)

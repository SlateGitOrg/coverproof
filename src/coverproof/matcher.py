"""Evaluate a parsed rule against a JSON event.

Comparison is case-insensitive (``re`` patterns are compiled with ``IGNORECASE`` and use search
semantics). A field that is missing from the event, or null, never matches a selection; the
negation of a selection on a missing field is therefore always true, which is exactly why fields
read only under ``not`` are tracked separately (see :meth:`coverproof.rules.Rule.fields`).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .rules import And, FieldTest, Node, Not, Or, Quantified, Ref, Rule, Selection

Event = Mapping[str, Any]
Aliases = Mapping[str, str]


def lookup(event: Event, path: str) -> tuple[bool, Any]:
    """Resolve a dotted path; a literal key containing dots wins over nesting."""
    if path in event:
        return True, event[path]
    current: Any = event
    for part in path.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).lower()


def _single(test: FieldTest, index: int, text: str) -> bool:
    if test.op == "re":
        return test.patterns[index].search(text) is not None
    value = test.values[index]
    if test.op == "equals":
        return text == value
    if test.op == "contains":
        return value in text
    if test.op == "startswith":
        return text.startswith(value)
    return text.endswith(value)


def field_test_matches(test: FieldTest, event: Event, aliases: Aliases | None = None) -> bool:
    path = (aliases or {}).get(test.field, test.field)
    found, value = lookup(event, path)
    if not found or value is None:
        return False
    candidates = value if isinstance(value, list) else [value]
    for candidate in candidates:
        if candidate is None:
            continue
        text = _text(candidate)
        results = (_single(test, i, text) for i in range(len(test.values)))
        if all(results) if test.require_all else any(results):
            return True
    return False


def selection_matches(selection: Selection, event: Event, aliases: Aliases | None = None) -> bool:
    return any(
        all(field_test_matches(t, event, aliases) for t in alt) for alt in selection.alternatives
    )


def _eval(node: Node, results: Mapping[str, bool]) -> bool:
    if isinstance(node, Ref):
        return results[node.name]
    if isinstance(node, Not):
        return not _eval(node.item, results)
    if isinstance(node, And):
        return all(_eval(item, results) for item in node.items)
    if isinstance(node, Or):
        return any(_eval(item, results) for item in node.items)
    assert isinstance(node, Quantified)
    hits = (results[name] for name in node.names)
    return any(hits) if node.mode == "any" else all(hits)


def evaluate(rule: Rule, event: Event, aliases: Aliases | None = None) -> bool:
    """True when ``event`` satisfies the rule's condition."""
    results = {
        name: selection_matches(selection, event, aliases)
        for name, selection in rule.selections.items()
    }
    return _eval(rule.condition, results)


def count_matches(rule: Rule, events: Iterable[Event], aliases: Aliases | None = None) -> int:
    return sum(1 for event in events if evaluate(rule, event, aliases))


def closest_miss(rule: Rule, events: Iterable[Event], aliases: Aliases | None = None) -> list[str]:
    """Describe the failing field tests of the nearest-to-matching positive selection.

    Used to tell an author why a rule never fires on its emulation sample: the result lists, for
    the event and selection with the fewest failed tests, each failed test and the value seen.
    """
    best: tuple[int, int, list[str]] | None = None
    for event_index, event in enumerate(events):
        for name in rule.positive_selections:
            for alt in rule.selections[name].alternatives:
                failed = [t for t in alt if not field_test_matches(t, event, aliases)]
                if not failed:
                    continue
                notes = []
                for test in failed:
                    path = (aliases or {}).get(test.field, test.field)
                    found, value = lookup(event, path)
                    seen = repr(value) if found else "(missing)"
                    notes.append(f"{name}: {test.describe()} does not match {seen}")
                key = (len(failed), event_index)
                if best is None or key < (best[0], best[1]):
                    best = (key[0], key[1], notes)
    return best[2] if best else []

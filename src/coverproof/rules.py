"""Loader for a documented subset of Sigma.

Supported
---------
* top-level keys ``title``, ``id``, ``status``, ``logsource``, ``detection``, ``tags``
  (other keys such as ``description`` or ``author`` are ignored);
* ``logsource`` with ``product``, ``category`` and ``service``;
* named selections: a map is an AND of field tests, a list of maps is an OR of those maps;
* field modifiers ``contains``, ``startswith``, ``endswith``, ``re`` and ``all``;
  a list of values is an OR, or an AND when the ``all`` modifier is present;
* ``condition`` with ``and``, ``or``, ``not``, parentheses, ``1 of <glob>``, ``all of <glob>``,
  ``1 of them`` and ``all of them``;
* technique tags of the form ``attack.tNNNN`` or ``attack.tNNNN.NNN``; a rule carries exactly one.

Anything else (aggregations, ``timeframe``, other modifiers, keyword lists, wildcards in plain
values, null values) raises :class:`RuleError` naming the rule and the construct.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class RuleError(ValueError):
    """A rule uses a construct outside the supported subset, or is malformed."""


MATCH_MODIFIERS = ("contains", "startswith", "endswith", "re")
TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
KEYWORDS = frozenset({"and", "or", "not", "of", "them", "all"})


@dataclass(frozen=True)
class LogSource:
    product: str | None = None
    category: str | None = None
    service: str | None = None

    @property
    def key(self) -> tuple[str | None, str | None, str | None]:
        return (self.product, self.category, self.service)

    @property
    def label(self) -> str:
        parts = [
            f"{name}={value}"
            for name, value in (
                ("product", self.product),
                ("category", self.category),
                ("service", self.service),
            )
            if value is not None
        ]
        return ", ".join(parts) or "(empty)"


@dataclass(frozen=True)
class FieldTest:
    """One ``field|modifier: values`` entry of a selection."""

    field: str
    op: str  # equals | contains | startswith | endswith | re
    values: tuple[str, ...]  # lower-cased, except for ``re`` patterns
    require_all: bool = False
    patterns: tuple[re.Pattern[str], ...] = ()

    def describe(self) -> str:
        key = self.field if self.op == "equals" else f"{self.field}|{self.op}"
        if self.require_all:
            key += "|all"
        shown = self.values[0] if len(self.values) == 1 else list(self.values)
        return f"{key}: {shown!r}"


@dataclass(frozen=True)
class Selection:
    name: str
    alternatives: tuple[tuple[FieldTest, ...], ...]

    @property
    def fields(self) -> frozenset[str]:
        return frozenset(t.field for alt in self.alternatives for t in alt)


@dataclass(frozen=True)
class Ref:
    name: str


@dataclass(frozen=True)
class Not:
    item: Node


@dataclass(frozen=True)
class And:
    items: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    items: tuple[Node, ...]


@dataclass(frozen=True)
class Quantified:
    """``1 of pattern`` (mode ``any``) or ``all of pattern`` (mode ``all``), pre-expanded."""

    mode: str
    pattern: str
    names: tuple[str, ...]


Node = Ref | Not | And | Or | Quantified


@dataclass(frozen=True)
class FieldUsage:
    all: frozenset[str]
    negated_only: frozenset[str]

    @property
    def positive(self) -> frozenset[str]:
        return self.all - self.negated_only


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    status: str
    logsource: LogSource
    selections: dict[str, Selection]
    condition: Node
    condition_text: str
    technique: str
    source: str = "<string>"
    tags: tuple[str, ...] = field(default=())

    def references(self) -> list[tuple[str, bool]]:
        """Every selection the condition mentions, with whether it sits under an odd ``not``."""
        out: list[tuple[str, bool]] = []
        _walk(self.condition, False, out)
        return out

    @property
    def positive_selections(self) -> list[str]:
        seen: list[str] = []
        for name, negated in self.references():
            if not negated and name not in seen:
                seen.append(name)
        return seen

    @property
    def fields(self) -> FieldUsage:
        positive: set[str] = set()
        negative: set[str] = set()
        for name, negated in self.references():
            (negative if negated else positive).update(self.selections[name].fields)
        return FieldUsage(
            all=frozenset(positive | negative), negated_only=frozenset(negative - positive)
        )


def _walk(node: Node, negated: bool, out: list[tuple[str, bool]]) -> None:
    if isinstance(node, Ref):
        out.append((node.name, negated))
    elif isinstance(node, Quantified):
        out.extend((name, negated) for name in node.names)
    elif isinstance(node, Not):
        _walk(node.item, not negated, out)
    else:
        for item in node.items:
            _walk(item, negated, out)


# --- parsing -------------------------------------------------------------------------------


def _label(rule_id: str, source: str) -> str:
    return f"rule {rule_id!r} ({source})"


def _parse_value(label: str, field_name: str, op: str, raw: Any) -> str:
    if raw is None:
        raise RuleError(f"{label}: unsupported construct: null value on field {field_name!r}")
    if isinstance(raw, dict | list):
        raise RuleError(f"{label}: unsupported construct: nested value on field {field_name!r}")
    text = str(raw).lower() if isinstance(raw, bool) else str(raw)
    if op == "equals" and ("*" in text or "?" in text):
        raise RuleError(
            f"{label}: unsupported construct: wildcard in plain value {text!r} on field "
            f"{field_name!r} (use contains, startswith or endswith)"
        )
    return text


def _parse_field_test(label: str, key: str, raw: Any) -> FieldTest:
    parts = key.split("|")
    name, mods = parts[0], parts[1:]
    if not name:
        raise RuleError(f"{label}: unsupported construct: empty field name in {key!r}")
    require_all = False
    op = "equals"
    for mod in mods:
        lowered = mod.lower()
        if lowered == "all":
            require_all = True
        elif lowered in MATCH_MODIFIERS:
            if op != "equals":
                raise RuleError(f"{label}: unsupported construct: {key!r} combines two modifiers")
            op = lowered
        else:
            raise RuleError(f"{label}: unsupported modifier {mod!r} on field {name!r}")
    raw_values = raw if isinstance(raw, list) else [raw]
    if not raw_values:
        raise RuleError(f"{label}: unsupported construct: empty value list on field {name!r}")
    values = tuple(_parse_value(label, name, op, v) for v in raw_values)
    patterns: tuple[re.Pattern[str], ...] = ()
    if op == "re":
        try:
            patterns = tuple(re.compile(v, re.IGNORECASE) for v in values)
        except re.error as exc:
            raise RuleError(
                f"{label}: invalid regular expression on field {name!r}: {exc}"
            ) from exc
    else:
        values = tuple(v.lower() for v in values)
    return FieldTest(name, op, values, require_all, patterns)


def _parse_selection(label: str, name: str, raw: Any) -> Selection:
    if isinstance(raw, dict):
        maps = [raw]
    elif isinstance(raw, list) and raw and all(isinstance(m, dict) for m in raw):
        maps = raw
    else:
        raise RuleError(
            f"{label}: unsupported construct: selection {name!r} must be a map or a list of maps "
            "(keyword lists are not supported)"
        )
    alternatives = []
    for item in maps:
        if not item:
            raise RuleError(f"{label}: unsupported construct: selection {name!r} has an empty map")
        alternatives.append(
            tuple(_parse_field_test(label, str(key), value) for key, value in item.items())
        )
    return Selection(name, tuple(alternatives))


_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class _ConditionParser:
    def __init__(self, text: str, names: list[str], label: str) -> None:
        if "|" in text:
            raise RuleError(f"{label}: unsupported construct: aggregation in condition {text!r}")
        self.tokens = _TOKEN.findall(text)
        self.pos = 0
        self.names = names
        self.label = label
        self.text = text

    def fail(self, message: str) -> RuleError:
        return RuleError(f"{self.label}: invalid condition {self.text!r}: {message}")

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise self.fail("unexpected end")
        self.pos += 1
        return token

    def parse(self) -> Node:
        if not self.tokens:
            raise self.fail("empty condition")
        node = self.parse_or()
        if self.peek() is not None:
            raise self.fail(f"unexpected token {self.peek()!r}")
        return node

    def parse_or(self) -> Node:
        items = [self.parse_and()]
        while (self.peek() or "").lower() == "or":
            self.take()
            items.append(self.parse_and())
        return items[0] if len(items) == 1 else Or(tuple(items))

    def parse_and(self) -> Node:
        items = [self.parse_not()]
        while (self.peek() or "").lower() == "and":
            self.take()
            items.append(self.parse_not())
        return items[0] if len(items) == 1 else And(tuple(items))

    def parse_not(self) -> Node:
        if (self.peek() or "").lower() == "not":
            self.take()
            return Not(self.parse_not())
        return self.parse_atom()

    def parse_atom(self) -> Node:
        token = self.take()
        lowered = token.lower()
        if token == "(":
            node = self.parse_or()
            if self.peek() != ")":
                raise self.fail("missing closing parenthesis")
            self.take()
            return node
        if lowered in ("1", "all") and (self.peek() or "").lower() == "of":
            self.take()
            pattern = self.take()
            return self.expand(lowered, pattern)
        if lowered == "of" or lowered.isdigit():
            raise RuleError(
                f"{self.label}: unsupported construct: quantifier {token!r} in condition"
            )
        if lowered in KEYWORDS or token == ")":
            raise self.fail(f"unexpected token {token!r}")
        if token not in self.names:
            raise self.fail(f"unknown selection {token!r}")
        return Ref(token)

    def expand(self, quantifier: str, pattern: str) -> Node:
        if pattern.lower() == "them":
            matched = tuple(self.names)
        else:
            matched = tuple(n for n in self.names if fnmatch.fnmatchcase(n, pattern))
        if not matched:
            raise self.fail(f"pattern {pattern!r} matches no selection")
        return Quantified("any" if quantifier == "1" else "all", pattern, matched)


def parse_condition(text: str, selection_names: list[str], label: str = "rule") -> Node:
    return _ConditionParser(text, selection_names, label).parse()


def parse_rule(data: Any, source: str = "<string>") -> Rule:
    if not isinstance(data, dict):
        raise RuleError(f"rule ({source}): top level must be a mapping")
    rule_id = str(data.get("id") or "").strip()
    if not rule_id:
        raise RuleError(f"rule ({source}): missing id")
    label = _label(rule_id, source)
    title = str(data.get("title") or "").strip()
    if not title:
        raise RuleError(f"{label}: missing title")

    raw_source = data.get("logsource")
    if not isinstance(raw_source, dict) or not raw_source:
        raise RuleError(f"{label}: missing logsource")
    unknown = set(raw_source) - {"product", "category", "service"}
    if unknown:
        raise RuleError(f"{label}: unsupported logsource key {sorted(unknown)[0]!r}")
    logsource = LogSource(**{k: str(v).lower() for k, v in raw_source.items() if v is not None})

    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise RuleError(f"{label}: missing detection")
    condition_text = detection.get("condition")
    if not isinstance(condition_text, str):
        raise RuleError(
            f"{label}: unsupported construct: condition must be a single string "
            "(lists of conditions are not supported)"
        )
    selections: dict[str, Selection] = {}
    for name, raw in detection.items():
        if name == "condition":
            continue
        if name == "timeframe":
            raise RuleError(f"{label}: unsupported construct: timeframe")
        selections[str(name)] = _parse_selection(label, str(name), raw)
    if not selections:
        raise RuleError(f"{label}: detection has no selections")
    condition = parse_condition(condition_text, list(selections), label)

    tags = tuple(str(t) for t in (data.get("tags") or []))
    techniques = [m.group(1).upper() for t in tags if (m := TECHNIQUE_TAG.match(t))]
    if len(techniques) != 1:
        raise RuleError(f"{label}: expected exactly one attack.tNNNN tag, found {len(techniques)}")
    return Rule(
        id=rule_id,
        title=title,
        status=str(data.get("status") or "experimental"),
        logsource=logsource,
        selections=selections,
        condition=condition,
        condition_text=condition_text.strip(),
        technique=techniques[0],
        source=source,
        tags=tags,
    )


def load_rule(path: Path) -> Rule:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RuleError(f"rule ({path.name}): invalid YAML: {exc}") from exc
    return parse_rule(data, path.name)


def load_rules(directory: Path) -> list[Rule]:
    """Load every ``*.yml`` rule in ``directory``, sorted by rule id; ids must be unique."""
    rules = [load_rule(p) for p in sorted(Path(directory).glob("*.yml"))]
    seen: dict[str, str] = {}
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"duplicate rule id {rule.id!r} in {rule.source} and {seen[rule.id]}")
        seen[rule.id] = rule.source
    return sorted(rules, key=lambda r: r.id)

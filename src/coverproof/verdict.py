"""One evidence-based verdict per rule.

Precedence, first match wins:

1. ``blind``       the log source is not onboarded (or not in the registry, or emits nothing);
2. ``broken``      a field read in a positive selection never occurs in the stream after aliasing;
3. ``unvalidated`` the rule does not fire on its technique's emulation sample;
4. ``noisy``       the rule fires on the benign baseline sample;
5. ``degraded``    the lowest field fill rate is below 0.9 or host coverage is below 0.8;
6. ``validated``   none of the above.

A field read only under ``not`` that is absent from the stream does not make a rule broken: the
exclusion can never match, so it is recorded as a reason and normally shows up as noise on the
baseline. The effective score is ``100 x min field fill x host coverage`` for validated and
degraded rules and 0 otherwise.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .matcher import closest_miss, evaluate
from .registry import Registry, Source
from .rules import Rule
from .telemetry import StreamProfile

BLIND = "blind"
BROKEN = "broken"
UNVALIDATED = "unvalidated"
NOISY = "noisy"
DEGRADED = "degraded"
VALIDATED = "validated"

# Best first: used to pick the status of a technique from its rules.
STATUS_RANK = (VALIDATED, DEGRADED, UNVALIDATED, NOISY, BROKEN, BLIND)

FILL_THRESHOLD = 0.9
COVERAGE_THRESHOLD = 0.8
SUGGESTION_CUTOFF = 0.7


@dataclass(frozen=True)
class Reason:
    code: str
    message: str
    fix: str


@dataclass(frozen=True)
class RuleVerdict:
    rule_id: str
    title: str
    technique: str
    status: str
    score: float
    min_fill: float | None
    host_coverage: float | None
    reasons: tuple[Reason, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "technique": self.technique,
            "status": self.status,
            "score": self.score,
            "min_fill": None if self.min_fill is None else round(self.min_fill, 4),
            "host_coverage": None if self.host_coverage is None else round(self.host_coverage, 4),
            "reasons": [{"code": r.code, "message": r.message, "fix": r.fix} for r in self.reasons],
        }


def pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _normal(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def suggest(field: str, source: Source, profile: StreamProfile) -> str | None:
    """Nearest known field name or telemetry path for a field the stream lacks."""
    candidates: dict[str, str] = {}
    for alias, path in source.aliases.items():
        if profile.fill_of(path) > 0:
            candidates[_normal(alias)] = f"alias {alias}"
    for path in sorted(profile.fill):
        candidates.setdefault(_normal(path), f"path {path}")
    matches = difflib.get_close_matches(
        _normal(field), list(candidates), n=1, cutoff=SUGGESTION_CUTOFF
    )
    return candidates[matches[0]] if matches else None


def _origin(rule_field: str, path: str) -> str:
    return rule_field if rule_field == path else f"{rule_field} ({path})"


def _blocked(rule: Rule, status: str, reasons: Sequence[Reason]) -> RuleVerdict:
    return RuleVerdict(rule.id, rule.title, rule.technique, status, 0.0, None, None, tuple(reasons))


def _fill_reasons(rule_field: str, path: str, source: Source, profile: StreamProfile) -> Reason:
    rate = profile.fill_of(path)
    weak = sorted(
        (rate_ou, ou)
        for ou, rate_ou in profile.fill_by_ou.get(path, {}).items()
        if rate_ou < FILL_THRESHOLD
    )
    detail = f"{_origin(rule_field, path)} is populated on {pct(rate)} of {source.stream} events"
    if weak:
        names = ", ".join(f"{ou} {pct(r)}" for r, ou in weak)
        detail += f"; below 90% in OU {names}"
        fix = f"Enable collection of {path} on {source.stream} hosts in OU " + ", ".join(
            ou for _, ou in weak
        )
    else:
        fix = f"Populate {path} in {source.stream} events"
    return Reason("low_fill", detail, fix)


def _coverage_reason(source: Source, profile: StreamProfile) -> Reason:
    missing = profile.hosts_in_scope - profile.hosts_seen
    detail = (
        f"stream {source.stream} reaches {profile.hosts_seen} of {profile.hosts_in_scope} "
        f"{source.platform} hosts ({pct(profile.host_coverage)})"
    )
    by_ou = ", ".join(f"{ou} {n}" for ou, n in sorted(profile.missing_by_ou.items()) if n)
    fix = f"Enable {source.stream} collection on the {missing} silent hosts"
    if by_ou:
        fix += f" (by OU: {by_ou})"
    return Reason("low_host_coverage", detail, fix)


def assess_rule(
    rule: Rule,
    registry: Registry,
    profiles: Mapping[str, StreamProfile],
    emulation: Mapping[str, Sequence[Mapping[str, Any]]],
    baseline: Mapping[str, Sequence[Mapping[str, Any]]],
) -> RuleVerdict:
    usage = rule.fields
    positive = sorted(usage.positive)
    negated = sorted(usage.negated_only)

    source = registry.find(rule.logsource)
    if source is None:
        return _blocked(
            rule,
            BLIND,
            [
                Reason(
                    "logsource_not_in_registry",
                    f"logsource {rule.logsource.label} is not in the data-source registry",
                    f"Onboard {rule.logsource.label} and add it to the registry "
                    f"(rule reads {', '.join(sorted(usage.all))})",
                )
            ],
        )
    profile = profiles[source.stream]
    if not source.onboarded:
        return _blocked(
            rule,
            BLIND,
            [
                Reason(
                    "source_not_onboarded",
                    f"log source {source.id} ({rule.logsource.label}) is declared but not "
                    f"onboarded, so {rule.id} sees no events",
                    f"Onboard {rule.logsource.label} (rule reads {', '.join(sorted(usage.all))})",
                )
            ],
        )
    if profile.events == 0:
        return _blocked(
            rule,
            BLIND,
            [
                Reason(
                    "no_telemetry",
                    f"stream {source.stream} has no events in the telemetry sample",
                    f"Check the {source.stream} collector",
                )
            ],
        )

    aliases = source.aliases
    absent_positive = [f for f in positive if profile.fill_of(source.path_for(f)) == 0.0]
    absent_negated = [f for f in negated if profile.fill_of(source.path_for(f)) == 0.0]

    notes: list[Reason] = []
    for name in absent_negated:
        path = source.path_for(name)
        hint = suggest(name, source, profile)
        fix = (
            f"Map {name} to {hint.split(' ', 1)[1]} in the registry aliases"
            if hint
            else f"Map {name} to a field {source.stream} emits"
        )
        notes.append(
            Reason(
                "negated_field_absent",
                f"exclusion field {_origin(name, path)} never occurs in {source.stream}, so its "
                "`not` filter can never exclude anything",
                fix,
            )
        )

    if absent_positive:
        reasons = []
        for name in absent_positive:
            path = source.path_for(name)
            hint = suggest(name, source, profile)
            fix = (
                f"Correct the rule: nearest field is {hint}"
                if hint
                else (f"Add an alias for {name} or correct the rule")
            )
            reasons.append(
                Reason(
                    "field_absent",
                    f"field {_origin(name, path)} never occurs in {source.stream}, so the rule "
                    "can never match",
                    fix,
                )
            )
        return _blocked(rule, BROKEN, reasons + notes)

    emulation_events = [
        e for e in emulation.get(rule.technique, ()) if e.get("stream") == source.stream
    ]
    if not emulation_events:
        return _blocked(
            rule,
            UNVALIDATED,
            [
                Reason(
                    "no_emulation_sample",
                    f"no {source.stream} emulation events exist for {rule.technique}",
                    f"Add an emulation sample for {rule.technique} on {source.stream}",
                ),
                *notes,
            ],
        )
    if not any(evaluate(rule, e, aliases) for e in emulation_events):
        misses = closest_miss(rule, emulation_events, aliases)
        detail = (
            f"does not fire on any of {len(emulation_events)} {rule.technique} emulation events"
        )
        if misses:
            detail += f"; nearest miss: {misses[0]}"
        return _blocked(
            rule,
            UNVALIDATED,
            [
                Reason(
                    "no_fire_on_emulation",
                    detail,
                    f"Fix the selection so it matches the emulated {rule.technique} activity",
                ),
                *notes,
            ],
        )

    baseline_events = baseline.get(source.stream, ())
    hits = sum(1 for e in baseline_events if evaluate(rule, e, aliases))
    if hits:
        fix = (
            f"Repair the exclusion first: {notes[0].fix}"
            if notes
            else "Tighten the selection or add an exclusion for the benign activity"
        )
        return _blocked(
            rule,
            NOISY,
            [
                Reason(
                    "fires_on_baseline",
                    f"fires on {hits} of {len(baseline_events)} benign {source.stream} "
                    "baseline events",
                    fix,
                ),
                *notes,
            ],
        )

    considered = positive + [f for f in negated if f not in absent_negated]
    fills = {f: profile.fill_of(source.path_for(f)) for f in considered}
    min_fill = min(fills.values())
    coverage = profile.host_coverage
    score = round(100 * min_fill * coverage, 2)
    reasons: list[Reason] = []
    for name in sorted(fills, key=lambda n: (fills[n], n)):
        if fills[name] < FILL_THRESHOLD:
            reasons.append(_fill_reasons(name, source.path_for(name), source, profile))
    if coverage < COVERAGE_THRESHOLD:
        reasons.append(_coverage_reason(source, profile))
    status = DEGRADED if reasons else VALIDATED
    return RuleVerdict(
        rule.id,
        rule.title,
        rule.technique,
        status,
        score,
        min_fill,
        coverage,
        tuple([*reasons, *notes]),
    )


def assess_rules(
    rules: Sequence[Rule],
    registry: Registry,
    profiles: Mapping[str, StreamProfile],
    emulation: Mapping[str, Sequence[Mapping[str, Any]]],
    baseline: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[RuleVerdict]:
    verdicts = [assess_rule(r, registry, profiles, emulation, baseline) for r in rules]
    return sorted(verdicts, key=lambda v: (v.technique, v.rule_id))

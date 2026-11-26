"""Render the assessment: tactic table, ATT&CK Navigator layer, gap report and stream profile."""

from __future__ import annotations

import json
from typing import Any

from .attack import COVERED, PARTIAL, Catalog, TechniqueResult, totals
from .telemetry import StreamProfile
from .verdict import (
    BLIND,
    BROKEN,
    DEGRADED,
    FILL_THRESHOLD,
    NOISY,
    UNVALIDATED,
    VALIDATED,
    RuleVerdict,
    pct,
)

LAYER_VERSIONS = {"navigator": "4.9.1", "layer": "4.5"}


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _table(header: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def _percent(numerator: float, denominator: float) -> str:
    return f"{100 * numerator / denominator:.0f}%" if denominator else "-"


def tactic_rows(results: list[TechniqueResult], catalog: Catalog) -> list[list[str]]:
    rows = []
    for tactic_id, tactic_name in [*catalog.tactics, (None, "Total")]:
        subset = totals(results, tactic_id)
        scores = [
            r.score
            for r in results
            if r.assessable and (tactic_id is None or r.technique.tactic == tactic_id)
        ]
        s = subset.by_status
        rows.append(
            [
                tactic_name,
                str(subset.assessable),
                str(subset.paper),
                str(s[VALIDATED]),
                str(s[DEGRADED]),
                str(s[UNVALIDATED]),
                str(s[NOISY]),
                str(s[BROKEN]),
                str(s[BLIND]),
                _percent(subset.paper, subset.assessable),
                _percent(sum(scores), 100 * len(scores)),
            ]
        )
    return rows


TACTIC_HEADER = [
    "Tactic",
    "Techniques",
    "Paper",
    "Validated",
    "Degraded",
    "Unvalidated",
    "Noisy",
    "Broken",
    "Blind",
    "Paper %",
    "Effective %",
]


def tactic_table(results: list[TechniqueResult], catalog: Catalog) -> str:
    return _table(TACTIC_HEADER, tactic_rows(results, catalog))


def summary_line(results: list[TechniqueResult]) -> str:
    t = totals(results)
    s = t.by_status
    return (
        f"Paper: {t.paper} of {t.assessable} techniques in the subset have a tagged rule "
        f"({t.assessable - t.paper} have none). "
        f"Effective: {s[VALIDATED]} validated, {s[DEGRADED]} degraded, {s[BLIND]} blind, "
        f"{s[BROKEN]} broken, {s[UNVALIDATED]} unvalidated, {s[NOISY]} noisy."
    )


def technique_table(results: list[TechniqueResult]) -> str:
    rows = []
    for r in results:
        if not r.paper and not r.rollup:
            continue
        status = r.status if r.paper else f"{r.rollup} (rollup)"
        rows.append(
            [
                r.technique.id,
                r.technique.name,
                r.technique.tactic,
                status,
                f"{r.score:.1f}",
                r.best.rule_id if r.best else "-",
            ]
        )
    return _table(["Technique", "Name", "Tactic", "Status", "Score", "Best rule"], rows)


def rule_table(verdicts: list[RuleVerdict]) -> str:
    rows = []
    for v in verdicts:
        rows.append(
            [
                v.rule_id,
                v.technique,
                v.status,
                f"{v.score:.1f}",
                "-" if v.min_fill is None else pct(v.min_fill),
                "-" if v.host_coverage is None else pct(v.host_coverage),
                v.reasons[0].message if v.reasons else "",
            ]
        )
    return _table(["Rule", "Technique", "Verdict", "Score", "Min fill", "Hosts", "Reason"], rows)


def assess_markdown(
    verdicts: list[RuleVerdict], results: list[TechniqueResult], catalog: Catalog
) -> str:
    return (
        "\n\n".join(
            [
                "# ATT&CK coverage: paper versus effective",
                "## By tactic\n\n" + tactic_table(results, catalog),
                summary_line(results),
                "## By technique\n\n" + technique_table(results),
                "## By rule\n\n" + rule_table(verdicts),
            ]
        )
        + "\n"
    )


def assess_json(verdicts: list[RuleVerdict], results: list[TechniqueResult]) -> str:
    t = totals(results)
    payload = {
        "totals": {"assessable": t.assessable, "paper": t.paper, **t.by_status},
        "techniques": [r.to_dict() for r in results if r.paper or r.rollup],
        "rules": [v.to_dict() for v in verdicts],
    }
    return json.dumps(payload, indent=2) + "\n"


# --- Navigator layer -------------------------------------------------------------------------


def _comment(result: TechniqueResult) -> str:
    best = result.best
    if best is None:
        total = len(result.children)
        return (
            f"{result.rollup}: {result.covered_children} of {total} listed sub-techniques covered"
        )
    if best.status in (VALIDATED, DEGRADED):
        assert best.min_fill is not None and best.host_coverage is not None
        text = (
            f"{best.status} via {best.rule_id}: min field fill {pct(best.min_fill)}, "
            f"host coverage {pct(best.host_coverage)}"
        )
        if best.reasons:
            text += f"; {best.reasons[0].message}"
        return text
    return f"{best.status} ({best.rule_id}): {best.reasons[0].message}"


def navigator_layer(
    results: list[TechniqueResult], catalog: Catalog, name: str = "coverproof effective coverage"
) -> dict[str, Any]:
    techniques = []
    for r in results:
        if not (r.paper or (r.children and r.rollup in (COVERED, PARTIAL))):
            continue
        techniques.append(
            {
                "techniqueID": r.technique.id,
                "tactic": r.technique.tactic,
                "score": round(r.score, 1),
                "comment": _comment(r),
                "enabled": True,
            }
        )
    return {
        "name": name,
        "versions": {"attack": catalog.version, **LAYER_VERSIONS},
        "domain": "enterprise-attack",
        "description": "Score = 100 x lowest field fill x host coverage of the best rule that "
        "is onboarded, populated, fires on its emulation sample and is silent on the baseline.",
        "gradient": {"colors": ["#ff6666", "#ffe766", "#8ec843"], "minValue": 0, "maxValue": 100},
        "techniques": techniques,
    }


def render_layer(layer: dict[str, Any]) -> str:
    return json.dumps(layer, indent=2) + "\n"


# --- gaps ------------------------------------------------------------------------------------


def gaps_markdown(results: list[TechniqueResult], catalog: Catalog) -> str:
    sections = ["# Coverage gaps"]
    for r in results:
        if not r.paper or r.status == VALIDATED or r.best is None:
            continue
        lines = [
            f"## {r.technique.id} {r.technique.name} ({r.technique.tactic}): "
            f"{r.status}, effective score {r.score:.1f}",
            f"- Rule `{r.best.rule_id}` {r.best.title}",
        ]
        for reason in r.best.reasons:
            lines.append(f"  - Reason: {reason.message}")
            lines.append(f"    Fix: {reason.fix}")
        sections.append("\n".join(lines))

    partial = [r for r in results if r.children and r.rollup == PARTIAL and not r.paper]
    if partial:
        lines = ["## Partial parents"]
        for r in partial:
            missing = [
                f"{c} {catalog.techniques[c].name}"
                for c in r.children
                if next(x for x in results if x.technique.id == c).score == 0
            ]
            lines.append(
                f"- {r.technique.id} {r.technique.name}: partial, {r.covered_children} of "
                f"{len(r.children)} listed sub-techniques covered; "
                f"not covered: {', '.join(missing)}"
            )
        sections.append("\n".join(lines))

    bare = [r for r in results if r.assessable and not r.paper]
    if bare:
        lines = ["## No rule at all"]
        lines += [f"- {r.technique.id} {r.technique.name} ({r.technique.tactic})" for r in bare]
        sections.append("\n".join(lines))
    return "\n\n".join(sections) + "\n"


# --- profile ---------------------------------------------------------------------------------


def profile_markdown(profiles: dict[str, StreamProfile]) -> str:
    rows = []
    for stream in sorted(profiles):
        p = profiles[stream]
        weak = []
        for path in sorted(p.fill, key=lambda k: (p.fill[k], k)):
            if p.fill[path] < FILL_THRESHOLD:
                by_ou = p.fill_by_ou.get(path, {})
                low = [f"{ou} {pct(v)}" for ou, v in sorted(by_ou.items()) if v < FILL_THRESHOLD]
                weak.append(f"{path} {pct(p.fill[path])}" + (f" ({', '.join(low)})" if low else ""))
        rows.append(
            [
                stream,
                "yes" if p.onboarded else "no",
                str(p.events),
                f"{p.hosts_seen}/{p.hosts_in_scope}",
                f"{p.host_coverage:.2f}",
                "; ".join(weak) or "-",
            ]
        )
    return (
        _table(
            ["Stream", "Onboarded", "Events", "Hosts", "Host coverage", "Fields under 90% fill"],
            rows,
        )
        + "\n"
    )

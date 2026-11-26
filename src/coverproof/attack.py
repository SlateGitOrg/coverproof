"""A bundled, hand-written subset of MITRE ATT&CK and the technique-level rollup.

A technique's score is the maximum over its rules; its status is that of its best rule. A parent
technique with listed sub-techniques is a rollup: it is ``covered`` only when every listed
sub-technique (or a rule tagged on the parent itself) has an effective score above zero,
``partial`` when only some do, and ``uncovered`` otherwise.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .verdict import STATUS_RANK, RuleVerdict

BUNDLED = Path(__file__).parent / "data" / "attack.json"
UNCOVERED = "uncovered"
COVERED = "covered"
PARTIAL = "partial"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    parent: str | None


@dataclass(frozen=True)
class Catalog:
    version: str
    tactics: tuple[tuple[str, str], ...]  # (id, display name), in kill-chain order
    techniques: dict[str, Technique]

    def children(self, parent: str) -> list[Technique]:
        return sorted(
            (t for t in self.techniques.values() if t.parent == parent), key=lambda t: t.id
        )


def load_catalog(path: Path | None = None) -> Catalog:
    data = json.loads(Path(path or BUNDLED).read_text(encoding="utf-8"))
    techniques = {
        t["id"]: Technique(t["id"], t["name"], t["tactic"], t["parent"]) for t in data["techniques"]
    }
    tactics = tuple((t["id"], t["name"]) for t in data["tactics"])
    known = {tid for tid, _ in tactics}
    for technique in techniques.values():
        if technique.tactic not in known:
            raise ValueError(f"{technique.id}: unknown tactic {technique.tactic!r}")
        if technique.parent is not None and technique.parent not in techniques:
            raise ValueError(f"{technique.id}: unknown parent {technique.parent!r}")
    return Catalog(str(data["attack_version"]), tactics, techniques)


@dataclass
class TechniqueResult:
    technique: Technique
    verdicts: list[RuleVerdict] = field(default_factory=list)
    children: list[str] = field(default_factory=list)
    status: str = UNCOVERED
    score: float = 0.0
    best: RuleVerdict | None = None
    rollup: str | None = None
    covered_children: int = 0

    @property
    def paper(self) -> bool:
        """True when at least one rule is tagged with this technique."""
        return bool(self.verdicts)

    @property
    def assessable(self) -> bool:
        """Counted in totals: leaf techniques, sub-techniques and parents with their own rules."""
        return not self.children or self.paper

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique.id,
            "name": self.technique.name,
            "tactic": self.technique.tactic,
            "status": self.status,
            "score": self.score,
            "rollup": self.rollup,
            "rules": [v.rule_id for v in self.verdicts],
            "best_rule": self.best.rule_id if self.best else None,
        }


def _best(verdicts: list[RuleVerdict]) -> RuleVerdict:
    """Highest score wins, so status, score and rule always describe the same rule."""
    return min(verdicts, key=lambda v: (-v.score, STATUS_RANK.index(v.status), v.rule_id))


def score_techniques(catalog: Catalog, verdicts: list[RuleVerdict]) -> list[TechniqueResult]:
    results = {tid: TechniqueResult(t) for tid, t in catalog.techniques.items()}
    for verdict in verdicts:
        if verdict.technique not in results:
            raise ValueError(
                f"rule {verdict.rule_id} is tagged {verdict.technique}, which is not in the "
                "bundled ATT&CK subset"
            )
        results[verdict.technique].verdicts.append(verdict)
    for result in results.values():
        result.children = [c.id for c in catalog.children(result.technique.id)]
        if result.verdicts:
            result.best = _best(result.verdicts)
            result.status = result.best.status
            result.score = result.best.score
    for result in results.values():
        if not result.children:
            continue
        child_scores = [results[c].score for c in result.children]
        result.covered_children = sum(1 for s in child_scores if s > 0)
        own_covered = result.paper and result.score > 0
        if own_covered or result.covered_children == len(result.children):
            result.rollup = COVERED
        elif result.covered_children:
            result.rollup = PARTIAL
        else:
            result.rollup = UNCOVERED
        if not result.paper:
            result.score = round(sum(child_scores) / len(child_scores), 2)
    return sorted(results.values(), key=lambda r: r.technique.id)


@dataclass(frozen=True)
class Totals:
    assessable: int
    paper: int
    by_status: dict[str, int]


def totals(results: list[TechniqueResult], tactic: str | None = None) -> Totals:
    rows = [r for r in results if r.assessable and (tactic is None or r.technique.tactic == tactic)]
    by_status = {status: 0 for status in STATUS_RANK}
    for row in rows:
        if row.paper:
            by_status[row.status] += 1
    return Totals(len(rows), sum(1 for r in rows if r.paper), by_status)

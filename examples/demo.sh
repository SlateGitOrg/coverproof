#!/usr/bin/env bash
# Full pipeline on the bundled fixtures: generate the synthetic telemetry, profile it,
# assess every rule, write the Navigator layer and list the gaps.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT="${1:-out}"

python -m coverproof.synth --out "$OUT/data"
echo
echo "== profile =="
coverproof profile --data "$OUT/data"
echo
echo "== assess =="
coverproof assess --data "$OUT/data" --out "$OUT/assess.md"
sed -n '/^## By tactic/,/^## By technique/p' "$OUT/assess.md" | sed '$d'
echo
echo "== layer =="
coverproof layer --data "$OUT/data" --out "$OUT/layer.json"
echo
echo "== gaps =="
coverproof gaps --data "$OUT/data"

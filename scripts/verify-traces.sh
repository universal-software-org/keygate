#!/usr/bin/env bash
# Phase 2 formal verification: generate fresh Quint ITF traces from formal/keygate.qnt
# and replay them against keygate_core::machine::Machine.
#
#   bash scripts/verify-traces.sh
#
# Env overrides:
#   QUINT_BIN   Quint command (default: npx -y @informalsystems/quint@0.35.0)
#   N_TRACES    Number of traces to generate (default: 40)
#   MAX_STEPS   Maximum steps per trace (default: 20)
#   SEED        Optional random seed for reproducible runs (default: 20261230)
#   BACKEND     Quint simulator backend: typescript | rust (default: typescript)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

Q="${QUINT_BIN:-npx -y @informalsystems/quint@0.35.0}"
N_TRACES="${N_TRACES:-40}"
MAX_STEPS="${MAX_STEPS:-20}"
SEED="${SEED:-20261230}"
BACKEND="${BACKEND:-typescript}"

python3 scripts/check-spec-lock.py --root "$ROOT" --lock-file formal/spec.lock \
  --expect formal/SPEC.md --expect formal/keygate.qnt --expect formal/BRIDGE_SPEC.md --expect formal/bridge.qnt

mkdir -p .work
WORK="$(mktemp -d "$ROOT/.work/itf.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "Generating $N_TRACES Quint ITF traces (max-steps=$MAX_STEPS, seed=$SEED, backend=$BACKEND)..."
$Q run formal/keygate.qnt \
  --backend="$BACKEND" \
  --n-traces="$N_TRACES" \
  --max-steps="$MAX_STEPS" \
  --max-samples="$((N_TRACES * 5))" \
  --seed="$SEED" \
  --mbt \
  --no-invariant \
  --out-itf="$WORK/trace_{seq}.itf.json" \
  --verbosity=0

COUNT="$(find "$WORK" -maxdepth 1 -name '*.itf.json' | wc -l)"
[ "$COUNT" -gt 0 ] || { echo "ERROR: no ITF traces generated" >&2; exit 1; }
echo "Generated $COUNT ITF traces. Validating against keygate-core::machine..."

KEYGATE_ITF_DIR="$WORK" cargo test --locked -p keygate-core --test trace_validation -- --nocapture

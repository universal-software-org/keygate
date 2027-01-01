#!/usr/bin/env bash
# Measures Rust line coverage the way CI does: the Linux-run tests plus the Linux end-to-end SSH test, in one report.
# Writes target/llvm-cov/coverage.json (read by coverage_ratchet.py) and target/llvm-cov/html/. Needs cargo-llvm-cov.
# keygate-win and keygate-mac are not measured: their tests only run on Windows and macOS.
set -euo pipefail
cd "$(dirname "$0")/.."

# Build in the public halves of the test update keys (seeds 7 and 9), so the update tests also check the built-in-key path.
_mldsa87_pub() {
    openssl genpkey -algorithm ML-DSA-87 -pkeyopt "hexseed:$1" 2>/dev/null \
        | openssl pkey -pubout -outform DER 2>/dev/null \
        | tail -c 2592 | od -An -tx1 | tr -d ' \n'
}
export KEYGATE_UPDATE_PUBKEY_STABLE="$(_mldsa87_pub "$(printf '07%.0s' {1..32})")"
export KEYGATE_UPDATE_PUBKEY_NIGHTLY="$(_mldsa87_pub "$(printf '09%.0s' {1..32})")"

# Match [profile.dev] opt-level=0 so cargo test and e2e-linux.sh's cargo build emit
# identical LLVM coverage hashes (avoiding mismatched-data warnings and dropped counters).
export CARGO_PROFILE_TEST_OPT_LEVEL=0

# shellcheck disable=SC1090
source <(cargo llvm-cov show-env --sh)
cargo llvm-cov clean --workspace
# Remove stale test executables left by rust-cache across commits/version bumps
# so llvm-cov never mixes old and new binaries (keeping third-party .rlib/.so cached).
find "${CARGO_LLVM_COV_TARGET_DIR:-target}/debug/deps" -maxdepth 1 -type f -executable ! -name '*.so' -delete 2>/dev/null || true
cargo test --locked -p keygate-core -p keygate-wire -p keygate-unix -p keygate-linux -p keygate-ssh -p keygate-bridge -p keygate-app \
    -- --skip the_rules_hold_after_every_step
cargo test --locked -p keygate-host --tests
bash scripts/e2e-linux.sh

mkdir -p target/llvm-cov
cargo llvm-cov report --json --summary-only --output-path target/llvm-cov/coverage.json
cargo llvm-cov report --html
cargo llvm-cov report --summary-only

#!/usr/bin/env bash
# Checks the Kani harnesses of keygate-core, keygate-wire, and keygate-host.
#   bash scripts/verify-kani.sh [package]     package: keygate-core, keygate-wire, or keygate-host; all three without it
#   ONLY="name name" runs just the harnesses whose names contain one of these.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo-kani >/dev/null || { echo "ERROR: cargo-kani not found (cargo install --locked kani-verifier && cargo kani setup)" >&2; exit 2; }

case "${1:-}" in
  "") packages=(keygate-core keygate-wire keygate-host) ;;
  keygate-core | keygate-wire | keygate-host) packages=("$1") ;;
  *) echo "ERROR: no such package: $1" >&2; exit 2 ;;
esac

only=()
for name in ${ONLY:-}; do only+=(--harness "$name"); done

failed=0
for package in "${packages[@]}"; do
  # CBMC forgets the constants in an array longer than 64 unless told otherwise, and the wire decoders then take hours.
  # For keygate-core the same setting does the opposite. --cbmc-args takes the rest of the line, so it stays last.
  extra=()
  [ "$package" != keygate-wire ] || extra=(--cbmc-args --max-field-sensitivity-array-size 1024)
  RUSTC_WRAPPER="" cargo kani -p "$package" -Z stubbing -Z unstable-options --harness-timeout 10m --output-format terse \
    "${only[@]}" "${extra[@]}" || failed=1
done
[ "$failed" = 0 ] || { echo "FAILED" >&2; exit 1; }
echo "OK: all Kani harnesses passed"

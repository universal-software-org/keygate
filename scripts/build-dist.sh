#!/usr/bin/env bash
# Builds the Windows programs to give out (install, or send to Microsoft) into dist/, without this PC's paths in them.
# dist/ is not rebuilt by anything else: the files that were checked are the files that get installed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
export RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER= CARGO_TARGET_DIR="$ROOT/.work/target-dist"
export RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=cargo --remap-path-prefix=$HOME/.rustup=rustup --remap-path-prefix=$ROOT=keygate"
cargo build -j 6 --release --locked --target x86_64-pc-windows-gnu -p keygate-win -p keygate-bridge -p keygate-ui --bins
mkdir -p dist
cp "$CARGO_TARGET_DIR"/x86_64-pc-windows-gnu/release/keygate{,-agent,-bridge,-ui}.exe dist/
for f in dist/*.exe; do
  if { strings "$f"; strings -e l "$f"; } | grep -iF -e "$HOME" -e "/$USER/" -e KEYGATE_TEST; then echo "$f holds something it should not"; exit 1; fi
done
(cd dist && sha256sum keygate.exe keygate-agent.exe keygate-bridge.exe keygate-ui.exe)

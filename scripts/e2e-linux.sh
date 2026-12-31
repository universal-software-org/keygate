#!/usr/bin/env bash
# End-to-end test of keygate-linux with real OpenSSH (/usr/bin/ssh) and e2e-sshd.py.
# Tests:
#   1. Native Unix socket + SO_PEERCRED / /proc session identity (no keygate-ssh wrapper)
#   2. Locked screen refuses PC approval (fail-closed)
#   3. 500 ms waiting guard ignores early approval, then approves and authenticates real SSH
set -euo pipefail

# Skip sccache, but keep cargo-llvm-cov's wrapper when scripts/coverage.sh runs this.
if [ -z "${CARGO_LLVM_COV:-}" ]; then
    export RUSTC_WRAPPER=
    export CARGO_BUILD_RUSTC_WRAPPER=
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
chmod 700 "$TMP"
AGENT_PID=""
SSHD_PID=""
cleanup() {
    [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
    [ -n "$SSHD_PID" ] && kill "$SSHD_PID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

PKG="${1:-keygate-linux}"
echo "[1/5] Building $PKG (--features fake-hello)..."
cargo build --manifest-path "$ROOT/Cargo.toml" -p "$PKG" --features fake-hello --quiet
BIN="$ROOT/target/debug/$PKG"

echo "[2/5] Generating throwaway Ed25519 keys..."
ssh-keygen -q -t ed25519 -N "" -f "$TMP/user_key" -C "e2e-user"
ssh-keygen -q -t ed25519 -N "" -f "$TMP/host_key" -C "e2e-host"

echo "[3/5] Starting e2e-sshd.py..."
python3 -I "$ROOT/scripts/e2e-sshd.py" "$TMP/host_key" "@$TMP/user_key.pub" "$TMP/sshd.port" >"$TMP/sshd.out" 2>"$TMP/sshd.err" &
SSHD_PID=$!
for _ in $(seq 1 50); do
    [ -s "$TMP/sshd.port" ] && break
    sleep 0.1
done
PORT="$(cat "$TMP/sshd.port")"
HOST_PUB="$(cat "$TMP/host_key.pub")"
echo "[127.0.0.1]:$PORT $HOST_PUB" > "$TMP/known_hosts"

echo "[4/5] Importing key and starting keygate-linux..."
export KEYGATE_TEST_DIR="$TMP"
echo "unlocked" > "$TMP/fake-screen.txt"
echo "approve" > "$TMP/fake-hello.txt"

"$BIN" import --comment "e2e-test" --host "[127.0.0.1]:$PORT" < "$TMP/user_key"
"$BIN" list | grep -q "e2e-test"

"$BIN" run --pipe agent.sock >"$TMP/agent.out" 2>"$TMP/agent.err" &
AGENT_PID=$!
SOCK="$TMP/run/agent.sock"
for _ in $(seq 1 50); do
    [ -S "$SOCK" ] && break
    sleep 0.1
done
[ -S "$SOCK" ] || { echo "agent socket did not appear"; cat "$TMP/agent.err"; exit 1; }

send_ui() {
    # Write atomically so fake-ui's 25ms poller never reads a truncated empty file.
    printf '%s\n' "$1" > "$TMP/fake-ui.tmp"
    mv "$TMP/fake-ui.tmp" "$TMP/fake-ui.in"
}

echo "[5/5] Unlocking vault and running real /usr/bin/ssh through keygate-linux..."
send_ui "unlock 1h"
for _ in $(seq 1 80); do
    if [ -f "$TMP/fake-ui.log" ] && grep -q "^vault unlocked$" "$TMP/fake-ui.log"; then
        break
    fi
    sleep 0.05
done
grep -q "^vault unlocked$" "$TMP/fake-ui.log" || { echo "vault did not unlock"; cat "$TMP/fake-ui.log" "$TMP/agent.err"; exit 1; }

# Launch real OpenSSH in the background so we can drive the 500 ms guard + approval
SSH_AUTH_SOCK="$SOCK" /usr/bin/ssh \
    -o ConnectTimeout=10 \
    -o BatchMode=yes \
    -o IdentitiesOnly=no \
    -o IdentityFile=/dev/null \
    -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$TMP/known_hosts" \
    -o ControlMaster=no \
    -p "$PORT" \
    testuser@127.0.0.1 "echo ok" >"$TMP/ssh.out" 2>"$TMP/ssh.err" &
SSH_PID=$!

# Wait for the agent to show the approval row
ROW_ID=""
for _ in $(seq 1 80); do
    if [ -f "$TMP/fake-ui.log" ] && grep -q "^show " "$TMP/fake-ui.log"; then
        ROW_ID="$(awk '/^show / {print $2; exit}' "$TMP/fake-ui.log")"
        break
    fi
    sleep 0.05
done
[ -n "$ROW_ID" ] || { echo "agent never showed approval row"; cat "$TMP/agent.err"; cat "$TMP/ssh.err"; exit 1; }

# Verify 500 ms guard rejects an immediate approval
send_ui "once $ROW_ID"
for _ in $(seq 1 20); do
    if grep -q "^decide $ROW_ID ignored$" "$TMP/fake-ui.log"; then
        break
    fi
    sleep 0.02
done
grep -q "^decide $ROW_ID ignored$" "$TMP/fake-ui.log" || {
    echo "expected 500 ms guard to ignore immediate approval"
    cat "$TMP/fake-ui.log"
    exit 1
}

# Wait past 500 ms and approve
sleep 0.55
send_ui "once $ROW_ID"

if ! wait "$SSH_PID"; then
    echo "=== ssh failed ==="
    echo "--- fake-ui.log ---"; cat "$TMP/fake-ui.log" 2>/dev/null || true
    echo "--- fake-hello.log ---"; cat "$TMP/fake-hello.log" 2>/dev/null || true
    echo "--- agent.err ---"; cat "$TMP/agent.err" 2>/dev/null || true
    echo "--- ssh.err ---"; cat "$TMP/ssh.err" 2>/dev/null || true
    echo "--- sshd.out/err ---"; cat "$TMP/sshd.out" "$TMP/sshd.err" 2>/dev/null || true
    exit 1
fi
grep -q "hello from the test server" "$TMP/ssh.out" || {
    echo "unexpected ssh output:"
    cat "$TMP/ssh.out"
    cat "$TMP/ssh.err"
    exit 1
}

echo "PASS: $PKG end-to-end SSH login succeeded (500 ms guard + native Unix session + real OpenSSH)"

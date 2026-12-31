#!/usr/bin/env bash
# Checks the agent<->UI IPC rules in formal/ui.qnt: the locked spec, the full TLC search, reachability of every key
# scenario, and deliberate mutations proving every rule can fail.
#   bash scripts/verify-ui-formal.sh [--draft]   --draft: skip the spec lock (before user review)
#   JOBS=3 sets parallelism. ONLY="name name" runs a subset.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
for j in "${JAVA_HOME:-/nonexistent}" "$HOME/.local/jdk-21"; do
  if [ -x "$j/bin/java" ]; then export JAVA_HOME="$j" PATH="$j/bin:$PATH"; break; fi
done
v="$(java -version 2>&1 | sed -n 's/.*version "\([0-9]*\).*/\1/p' | head -1)"
[ "${v:-0}" -ge 21 ] || { echo "ERROR: Java 21+ needed (found ${v:-none})" >&2; exit 2; }
export Q="${QUINT_BIN:-npx -y @informalsystems/quint@0.35.0}"
mkdir -p .work; WORK="$(mktemp -d "$ROOT/.work/run.XXXXXX")"; export WORK
trap 'rm -rf "$WORK"' EXIT

if [ "${1:-}" = "--draft" ]; then echo "DRAFT: spec lock not checked"; else
  python3 scripts/check-spec-lock.py --root "$ROOT" --lock-file formal/spec.lock \
    --expect formal/SPEC.md --expect formal/keygate.qnt \
    --expect formal/BRIDGE_SPEC.md --expect formal/bridge.qnt \
    --expect formal/UI_SPEC.md --expect formal/ui.qnt
fi
$Q typecheck formal/ui.qnt >/dev/null

# name | invariant | expected result | find ==> replace (";;" separates several)
cat > "$WORK/jobs" <<'J'
all-rules|safety|ok|
reaches-accepted|neverAccepted|violation|
reaches-rejected-deaf|neverRejectedDeaf|violation|
reaches-rejected-stale-gen|neverRejectedStaleGen|violation|
reaches-rejected-dead-session|neverRejectedDeadSession|violation|
reaches-rejected-locked|neverRejectedLocked|violation|
reaches-deny-while-locked|neverDenyWhileLocked|violation|
reaches-reshow-after-hide|neverReshown|violation|
reaches-approved-after-crash|neverApprovedAfterCrash|violation|
reaches-idle-exited|neverIdleExited|violation|
reaches-respawned-after-idle|neverRespawnedAfterIdle|violation|
reaches-main-while-prompt|neverMainWhilePrompt|violation|
arrive-sets-visible|visibleBeforeDeaf|violation|visibleAt' = -1,\n      sentVis' = sentVis.union(Set({ s: s, g: g })),==>visibleAt' = now,\n      sentVis' = sentVis.union(Set({ s: s, g: g })),
respawn-keeps-visible|visibleBeforeDeaf|violation|layoutGen' = g,\n      visibleAt' = -1,\n      sentVis' = if (hasOpen)==>layoutGen' = g,\n      visibleAt' = now,\n      sentVis' = if (hasOpen)
click-ignores-deaf|deafBlocksClick|violation|val deafOk = visibleAt != -1 and now >= visibleAt + DEAF==>val deafOk = visibleAt != -1
click-before-visible|deafBlocksClick|violation|val deafOk = visibleAt != -1 and now >= visibleAt + DEAF==>val deafOk = true
click-ignores-gen|exactGenerationOnly|violation|val genOk = m.g == layoutGen==>val genOk = true
crash-closes-requests|crashMeansNoAnswer|violation|      last' = { ...NOTHING, kind: "crash", session: crashed, openBefore: openReqs, closedBefore: closedReqs },\n      now' = now,\n      nextSession' = nextSession,\n      layoutGen' = layoutGen,\n      openReqs' = openReqs,==>      last' = { ...NOTHING, kind: "crash", session: crashed, openBefore: openReqs, closedBefore: closedReqs },\n      now' = now,\n      nextSession' = nextSession,\n      layoutGen' = layoutGen,\n      openReqs' = EMPTY_REQS,
crash-keeps-visible|crashMeansNoAnswer|violation|      liveSession' = 0,\n      visibleAt' = -1,\n      deadSessions' = deadSessions.union(Set(crashed)),==>      liveSession' = 0,\n      visibleAt' = visibleAt,\n      deadSessions' = deadSessions.union(Set(crashed)),
dead-session-click-accepted|oldSessionIgnored|violation|val sessionOk = m.s == liveSession and liveSession != 0==>val sessionOk = true;;val genOk = m.g == layoutGen==>val genOk = true
dead-session-visible-accepted|oldSessionIgnored|violation|val valid = m.s == liveSession and m.g == layoutGen and liveSession != 0 and hasOpen==>val valid = m.g == layoutGen and hasOpen
click-accepts-closed-req|noStaleApproval|violation|val isOpen = reqUntil > 0 and now < reqUntil==>val isOpen = true
tick-leaks-idle-ui|exitWhenIdle|violation|val shouldQuit = liveSession != 0 and not(stillHasOpen) and not(mainOpen)==>val shouldQuit = false
close-main-leaks-idle-ui|exitWhenIdle|violation|val shouldQuit = liveSession != 0 and not(hasOpen)==>val shouldQuit = false
close-main-closes-requests|mainDoesNotApprove|violation|      last' = { ...NOTHING, kind: "main_close", session: liveSession, openBefore: openReqs, closedBefore: closedReqs },\n      now' = now,\n      nextSession' = nextSession,\n      layoutGen' = layoutGen,\n      openReqs' = openReqs,==>      last' = { ...NOTHING, kind: "main_close", session: liveSession, openBefore: openReqs, closedBefore: closedReqs },\n      now' = now,\n      nextSession' = nextSession,\n      layoutGen' = layoutGen,\n      openReqs' = EMPTY_REQS,
locked-allows-approve|lockedBlocksApprove|violation|val lockOk = not(locked) or ck == "deny"==>val lockOk = true
click-closes-row-directly|noStaleApproval|violation|        wasLocked: locked,\n        openBefore: openReqs,\n        closedBefore: closedReqs,\n      },\n      now' = now,\n      liveSession' = liveSession,\n      nextSession' = nextSession,\n      openReqs' = openReqs,\n      hiddenReqs' = hiddenReqs,\n      mainOpen' = mainOpen,\n      locked' = locked,\n      asked' = asked,\n      closedReqs' = closedReqs,==>        wasLocked: locked,\n        openBefore: openReqs,\n        closedBefore: closedReqs,\n      },\n      now' = now,\n      liveSession' = liveSession,\n      nextSession' = nextSession,\n      openReqs' = openReqs,\n      hiddenReqs' = hiddenReqs,\n      mainOpen' = mainOpen,\n      locked' = locked,\n      asked' = asked,\n      closedReqs' = if (accepted) closedReqs.union(Set(r)) else closedReqs,
J

if [ -n "${ONLY:-}" ]; then awk -F'|' -v only=" $ONLY " 'index(only, " " $1 " ")' "$WORK/jobs" > "$WORK/some"; mv "$WORK/some" "$WORK/jobs"; fi
[ -s "$WORK/jobs" ] || { echo "ERROR: no such check" >&2; exit 2; }

one() {
  local n="$1" name inv want patch d out port
  IFS='|' read -r name inv want patch < <(sed -n "${n}p" "$WORK/jobs")
  d="$WORK/$name"; mkdir -p "$d"; port=$((19400 + n))
  if ! PATCH="$patch" python3 - "$d/ui.qnt" <<'P'
import os, sys
s = open('formal/ui.qnt', encoding='utf-8').read()
for part in filter(None, os.environ['PATCH'].split(';;')):
    a, b = (x.replace('\\n', '\n') for x in part.split('==>'))
    assert a in s, f'text to change not found: {a!r}'
    s = s.replace(a, b, 1)
open(sys.argv[1], 'w', encoding='utf-8').write(s)
P
  then echo "FAIL $name: patch does not apply"; return 1; fi
  export _JAVA_OPTIONS="${_JAVA_OPTIONS:--Xmx1600m -XX:MaxDirectMemorySize=600m -XX:ActiveProcessorCount=2}"
  out="$(cd "$d" && TMPDIR="$d" nice -n 10 $Q verify ui.qnt --backend=tlc --server-endpoint="localhost:$port" --invariant="$inv" 2>&1 || true)"
  if grep -q "^\[$want\]" <<<"$out" && { [ "$want" = violation ] || grep -q ' 0 states left on queue\.' <<<"$out"; }; then
    echo "PASS $name ($inv: $want) $(grep -o '[0-9]* distinct states found, 0 states left' <<<"$out" | tail -1)"
  else
    echo "FAIL $name ($inv: wanted $want)"; tail -12 <<<"$out" | cut -c1-300; return 1
  fi
}
export -f one
total="$(wc -l < "$WORK/jobs")"
if seq "$total" | xargs -P "${JOBS:-3}" -I{} bash -c 'one {}'; then echo "OK: $total of $total checks passed"; else echo "FAILED" >&2; exit 1; fi

#!/usr/bin/env bash
# Checks the bridge rules in formal/bridge.qnt: the full search of each part, that the model really reaches the cases that
# matter, and that deliberate bugs are caught by the rule that should catch them. Independent checks run side by side.
#   bash scripts/verify-bridge-formal.sh [--draft]     --draft: skip the spec lock (before the user has reviewed the spec)
#   JOBS=3 sets how many run at once. ONLY="name name" runs just those.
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
    --expect formal/SPEC.md --expect formal/keygate.qnt --expect formal/BRIDGE_SPEC.md --expect formal/bridge.qnt
fi
$Q typecheck formal/bridge.qnt >/dev/null

# name | part | invariant | expected result | find ==> replace (";;" separates several)
cat > "$WORK/jobs" <<'J'
all-rules-pairing|pairing|safety|ok|
all-rules-requests|requests|safety|ok|
all-rules-vault|vault|safety|ok|
all-rules-warm|warm|safety|ok|
reaches-warm-unlock|warm|neverWarmUnlocked|violation|
reaches-warm-lock|warm|neverWarmLocked|violation|
reaches-pairing|pairing|neverPaired|violation|
reaches-address-change-during-pairing|pairing|neverChurn|violation|
reaches-second-secret|pairing|neverSecondSecret|violation|
reaches-expired-secret|pairing|neverExpiredSecret|violation|
reaches-signed|requests|neverSigned|violation|
reaches-refused|requests|neverRefused|violation|
reaches-not-accepted|requests|neverNotAccepted|violation|
reaches-no-answer|requests|neverNoAnswer|violation|
reaches-forgotten-end|requests|neverForgotten|violation|
reaches-expired-request|requests|neverExpiredRequest|violation|
reaches-removal-with-a-request|requests|neverRemovedWaiting|violation|
reaches-second-refusal-push|vault|neverSecondRefusalPush|violation|
reaches-throttled-refusal|vault|neverThrottled|violation|
reaches-unlock-wait-ended-by-vault|vault|neverUnlockedInTime|violation|
secret-used-twice|pairing|secretOnce|violation| and not(pairing.used) and now==> and now
secret-after-its-time|pairing|secretFresh|violation| and now < pairing.until\n    val sent==>\n    val sent
old-secret-taken|pairing|secretFresh|violation|val ok = pairing.secret == g==>val ok = pairing.secret != 0
address-not-frozen|pairing|addressFrozen|violation|val sent = if (pairing.frozen != 0) pairing.frozen else address==>val sent = address
freeze-follows-network|pairing|addressFrozen|violation|frozen: if (pairing.frozen == 0) a else pairing.frozen==>frozen: a
denied-pair-replaces-candidate|pairing|oneCandidate|violation|candidate' = if (ok) { who: who, state: "waiting" } else candidate,==>candidate' = { who: who, state: "waiting" },
any-phone-confirms|pairing|confirmedByKeygate|violation|if (candidate.who == who)==>if (candidate.who != "none")
end-leaves-candidate|pairing|endRefuses|violation|candidate' = if (candidate.state == "waiting") { ...candidate, state: "refused" } else candidate,==>candidate' = candidate,
other-phone-answers|requests|pairedOnly|violation|      phone == who,\n==>
ask-without-phone|requests|pairedOnly|violation|val taken = phone != "none" and room==>val taken = room
removal-keeps-unlock|vault|pairedOnly|violation|unlock' = 0,\n    last' = { ...NOTHING, kind: "removed"==>unlock' = unlock,\n    last' = { ...NOTHING, kind: "removed"
unlock-without-phone|vault|pairedOnly|violation|if (phone != "none") now + UNLOCK_TIME else unlock==>now + UNLOCK_TIME
forgotten-end-is-signed|requests|outcomeTrue|violation|else if (ends.length() == 0) "gone"==>else if (ends.length() == 0) "signed"
ends-swapped|requests|outcomeTrue|violation|signed) "signed"\n      else "refused"==>signed) "refused"\n      else "signed"
closed-request-stays|requests|noResurrection|violation|requests' = requests.exclude(waiting),==>requests' = requests,
removal-keeps-requests|requests|noResurrection|violation|requests' = Set(),\n    ended'==>requests' = requests,\n    ended'
history-unbounded|requests|bounded|violation|closed' = if (grown.length() > HISTORY) grown.slice(1, grown.length()) else grown,==>closed' = grown,
requests-unbounded|requests|bounded|violation|val room = requests.size() < ROOM==>val room = true
closed-at-pc-not-told|requests|endIsTold|violation|if (waiting.exists(r => not(r.byPhone))) "quiet" else "none"==>"none"
timeout-keeps-by-phone|requests|endIsTold|violation|requests' = if (late) requests.map(r => if (r.id == w.id) { ...r, byPhone: false } else r) else requests,==>requests' = requests,
rejection-keeps-by-phone|requests|endIsTold|violation|rejected: r.rejected + 1, byPhone: false }==>rejected: r.rejected + 1 }
expired-request-offered|requests|noStaleOffered|violation|requests.filter(r => now < r.until)==>requests
open-vault-keeps-unlock|vault|unlockHonest|violation|unlock' = if (isOpen) 0 else unlock,==>unlock' = unlock,
lock-not-told|vault|vaultAsTold|violation|      vault' = until,==>      vault' = if (isOpen) until else vault,
refusals-not-throttled|vault|refusalThrottled|violation|val push = refusedAt == -1 or now >= refusedAt + REFUSAL_GAP==>val push = true
warm-without-phone|warm|pairedOnly|violation|val until = if (armed and phone != "none") now + VAULT_TIME else 0==>val until = if (armed) now + VAULT_TIME else 0
warm-removal-keeps-offer|warm|pairedOnly|violation|told' = told, warmUntil' = 0, warmEpoch' = 0, toldWarm' = 0==>told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = 0
warm-stale-offered|warm|noStaleOffered|violation|def offeredWarm = if (phone == "none" or now >= warmUntil) 0 else warmEpoch==>def offeredWarm = if (phone == "none") 0 else warmEpoch
warm-action-flips-vault|warm|vaultAsTold|violation|requests' = requests, closed' = closed, waiters' = waiters, vault' = vault, warmUntil' = warmUntil==>requests' = requests, closed' = closed, waiters' = waiters, vault' = if (isUnlock) now + VAULT_TIME else 0, warmUntil' = warmUntil
J

if [ -n "${ONLY:-}" ]; then awk -F'|' -v only=" $ONLY " 'index(only, " " $1 " ")' "$WORK/jobs" > "$WORK/some"; mv "$WORK/some" "$WORK/jobs"; fi
[ -s "$WORK/jobs" ] || { echo "ERROR: no such check" >&2; exit 2; }

one() {
  local n="$1" name part inv want patch d out port
  IFS='|' read -r name part inv want patch < <(sed -n "${n}p" "$WORK/jobs")
  d="$WORK/$name"; mkdir -p "$d"; port=$((19200 + n))
  if ! PART="$part" PATCH="$patch" python3 - "$d/bridge.qnt" <<'P'
import os, re, sys
s = open('formal/bridge.qnt', encoding='utf-8').read()
s, found = re.subn(r'pure val PARTS = .*', 'pure val PARTS = Set("%s")' % os.environ['PART'], s)
assert found == 1, 'PARTS not found'
for change in filter(None, os.environ['PATCH'].split(';;')):
    a, b = (x.replace('\\n', '\n') for x in change.split('==>'))
    assert a in s, f'text to change not found: {a!r}'
    s = s.replace(a, b, 1)
open(sys.argv[1], 'w', encoding='utf-8').write(s)
P
  then echo "FAIL $name: patch does not apply"; return 1; fi
  # Quint gives each TLC 8 GB and every core on its command line. Only _JAVA_OPTIONS overrides that.
  export _JAVA_OPTIONS="${_JAVA_OPTIONS:--Xmx2400m -XX:MaxDirectMemorySize=900m -XX:ActiveProcessorCount=4}"
  out="$(cd "$d" && TMPDIR="$d" nice -n 10 $Q verify bridge.qnt --backend=tlc --server-endpoint="localhost:$port" --invariant="$inv" 2>&1 || true)"
  if grep -q "^\[$want\]" <<<"$out" && { [ "$want" = violation ] || grep -q ' 0 states left on queue\.' <<<"$out"; }; then
    echo "PASS $name ($inv: $want) $(grep -o '[0-9]* distinct states found, 0 states left' <<<"$out" | tail -1)"
  else
    echo "FAIL $name ($inv: wanted $want)"; tail -8 <<<"$out" | cut -c1-300; return 1
  fi
}
export -f one
total="$(wc -l < "$WORK/jobs")"
if seq "$total" | xargs -P "${JOBS:-3}" -I{} bash -c 'one {}'; then echo "OK: $total of $total checks passed"; else echo "FAILED" >&2; exit 1; fi

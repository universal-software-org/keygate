#!/usr/bin/env bash
# Checks the mobile app state machine rules in formal/app.qnt: the locked spec, the full TLC search, reachability of
# every key scenario, and deliberate mutations proving every rule can fail.
#   bash scripts/verify-app-formal.sh [--draft]   --draft: skip the spec lock (before user review)
#   JOBS=3 sets parallelism. ONLY="name name" runs a subset.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
for j in "${JAVA_HOME:-/nonexistent}" "$HOME/.local/jdk-21" "$HOME/Android/jdk"; do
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
    --expect formal/UI_SPEC.md --expect formal/ui.qnt \
    --expect formal/APP_SPEC.md --expect formal/app.qnt
fi
$Q typecheck formal/app.qnt >/dev/null

# name | invariant | expected result | find ==> replace (";;" separates several)
cat > "$WORK/jobs" <<'J'
all-rules|safety|ok|
reaches-signed|neverSigned|violation|
reaches-abandoned-finger|neverAbandonedFinger|violation|
reaches-adopted-list|neverAdoptedList|violation|
reaches-dropped-stale-epoch|neverDroppedStaleEpoch|violation|
reaches-blocked-early-tap|neverBlockedEarlyTap|violation|
reaches-blocked-invalid-approve|neverBlockedInvalidApprove|violation|
approve-ignores-guard|tapGuardBlocksEarly|violation|val canAct = not(open.closed) and not(open.busy) and now < open.req.until and guardOk==>val canAct = not(open.closed) and not(open.busy) and now < open.req.until
open-no-guard-reset|tapGuardBlocksEarly|violation|      screen' = "approval",\n      guardSince' = now,==>      screen' = "approval",\n      guardSince' = guardSince,
list-seen-no-guard-reset|tapGuardBlocksEarly|violation|      guardSince' = now,\n      storedList' = storedList,\n      snapList' = snapList,\n      snapReq' = snapReq,\n      open' = open,\n      shownList' = shownList,\n      listSeen' = true,==>      guardSince' = guardSince,\n      storedList' = storedList,\n      snapList' = snapList,\n      snapReq' = snapReq,\n      open' = open,\n      shownList' = shownList,\n      listSeen' = true,
ask-remove-no-guard-reset|tapGuardBlocksEarly|violation|      screen' = "remove",\n      guardSince' = now,==>      screen' = "remove",\n      guardSince' = guardSince,
approve-allows-invalid|noSignInvalidOrUnoffered|violation|val ok = canAct and offered==>val ok = canAct
unknown-server-window|noSignInvalidOrUnoffered|violation|r.valid and (c == "once" or (r.knownServer and c == "window"))==>r.valid
approve-after-deadline|noSignInvalidOrUnoffered|violation|val canAct = not(open.closed) and not(open.busy) and now < open.req.until and guardOk==>val canAct = not(open.closed) and not(open.busy) and guardOk
approve-substitutes-window|noSignInvalidOrUnoffered|violation|val pf: PendingFinger = { epoch: epoch, attempt: att, reqId: open.req.id, handle: open.req.handle, choice: choice }==>val pf: PendingFinger = { epoch: epoch, attempt: att, reqId: open.req.id, handle: open.req.handle, choice: "window" };;open' = if (ok) { ...open, busy: true, fingerActive: true, attempt: att, choice: choice, approving: true } else open,==>open' = if (ok) { ...open, busy: true, fingerActive: true, attempt: att, choice: "window", approving: true } else open,
finger-sends-after-expiry|noLateOrStaleSend|violation|val send = matchOpen and signed and now < open.req.until==>val send = matchOpen and signed
cancelled-finger-sends|noLateOrStaleSend|violation|val send = matchOpen and signed and now < open.req.until==>val send = matchOpen and now < open.req.until
stale-attempt-finger-sends|noLateOrStaleSend|violation|      and pf.attempt == open.attempt\n      and pf.reqId == open.req.id\n      and pf.handle == open.req.handle==>      and pf.reqId == open.req.id
closed-reopened-and-sent|noLateOrStaleSend|violation|      and open.active\n      and not(open.closed)\n      and open.fingerActive==>      and open.active;;open' = if (send) { ...open, fingerActive: false, busy: true, approving: true }==>open' = if (send) { ...open, closed: false, fingerActive: false, busy: true, approving: true }
old-attempt-rewrites-open|noLateOrStaleSend|violation|      and pf.attempt == open.attempt\n      and pf.reqId == open.req.id\n      and pf.handle == open.req.handle==>      and true;;open' = if (send) { ...open, fingerActive: false, busy: true, approving: true }==>open' = if (send) { ...open, attempt: pf.attempt, choice: pf.choice, req: { ...open.req, id: pf.reqId, handle: pf.handle }, fingerActive: false, busy: true, approving: true }
gone-does-not-close|goneOrChangedClosesAndAbandons|violation|val shouldClose = canFollow and (gone or changed)==>val shouldClose = false
changed-while-finger-ignored|goneOrChangedClosesAndAbandons|violation|val canFollow = not(stale) and open.active and not(open.closed) and (not(open.busy) or open.fingerActive)==>val canFollow = not(stale) and open.active and not(open.closed) and not(open.busy)
swap-open-request|goneOrChangedClosesAndAbandons|violation|      open' = if (shouldClose) {\n        ...open, closed: true, busy: false, fingerActive: false, ending: "ended",\n      }==>      open' = if (shouldClose and nextReq.id != 0) {\n        ...open, req: nextReq, closed: false, busy: false, fingerActive: false,\n      } else if (shouldClose) {\n        ...open, closed: true, busy: false, fingerActive: false, ending: "ended",\n      }
never-abandons-finger|goneOrChangedClosesAndAbandons|violation|val abandoned = shouldClose and open.fingerActive==>val abandoned = false
abandon-on-unchanged|goneOrChangedClosesAndAbandons|violation|val abandoned = shouldClose and open.fingerActive==>val abandoned = not(stale) and open.fingerActive
gone-ignored|goneOrChangedClosesAndAbandons|violation|      snapReq' = if (stale) snapReq else nextReq,==>      snapReq' = if (stale or (open.active and snapReq.id == open.req.id and nextReq.id != open.req.id)) snapReq else nextReq,
list-change-ignored-on-keys|goneOrChangedClosesAndAbandons|violation|      snapList' = if (stale) snapList else newList,==>      snapList' = if (stale or screen == "keys") snapList else newList,
no-deadline-update|goneOrChangedClosesAndAbandons|violation|val updateDeadline = canFollow and sameId and not(changed)==>val updateDeadline = false
fetch-reopens-closed|goneOrChangedClosesAndAbandons|violation|      } else if (updateDeadline) {\n        ...open, req: { ...open.req, until: nextReq.until },\n      } else open,==>      } else if (updateDeadline) {\n        ...open, req: { ...open.req, until: nextReq.until },\n      } else if (not(stale) and open.active and open.closed) {\n        ...open, closed: false,\n      } else open,
fetch-clears-busy|goneOrChangedClosesAndAbandons|violation|      } else if (updateDeadline) {\n        ...open, req: { ...open.req, until: nextReq.until },\n      }==>      } else if (updateDeadline) {\n        ...open, busy: false, fingerActive: false, req: { ...open.req, until: nextReq.until },\n      }
fetch-auto-opens|goneOrChangedClosesAndAbandons|violation|      screen' = screen,\n      guardSince' = if (shouldClose) now else guardSince,\n      storedList' = storedList,\n      snapList' = if (stale) snapList else newList,\n      snapReq' = if (stale) snapReq else nextReq,==>      screen' = if (not(stale) and not(open.active) and nextReq.id != 0) "approval" else screen,\n      guardSince' = if (shouldClose) now else guardSince,\n      storedList' = storedList,\n      snapList' = if (stale) snapList else newList,\n      snapReq' = if (stale) snapReq else nextReq,
fetch-failed-closes-open|goneOrChangedClosesAndAbandons|violation|      snapList' = if (stale) snapList else 0,\n      snapReq' = if (stale) snapReq else NO_REQ,\n      open' = open,==>      snapList' = if (stale) snapList else 0,\n      snapReq' = if (stale) snapReq else NO_REQ,\n      open' = if (stale) open else NO_OPEN,
back-while-busy|noSecondAnswerWhileBusy|violation|val blocked = screen == "approval" and open.busy==>val blocked = false
fetch-adopts-list|listTakeExactAndSeen|violation|      storedList' = storedList,\n      snapList' = if (stale) snapList else newList,==>      storedList' = if (stale) storedList else newList,\n      snapList' = if (stale) snapList else newList,
show-list-pre-seen|listTakeExactAndSeen|violation|      shownList' = snapList,\n      listSeen' = false,==>      shownList' = snapList,\n      listSeen' = true,
take-list-unseen|listTakeExactAndSeen|violation|val ok = not(confirmPending) and listSeen and guardOk and sameList==>val ok = not(confirmPending) and guardOk and sameList
confirm-stale-list|listTakeExactAndSeen|violation|    val sameList = valid and snapList == pc.list\n    val adopt = sameList and yes==>    val sameList = valid\n    val adopt = sameList and yes;;storedList' = if (adopt) pc.list else storedList==>storedList' = if (adopt) snapList else storedList
cancelled-confirm-adopts|listTakeExactAndSeen|violation|    val sameList = valid and snapList == pc.list\n    val adopt = sameList and yes==>    val sameList = valid and snapList == pc.list\n    val adopt = sameList
confirm-after-back-adopts|listTakeExactAndSeen|violation|      and confirmPending\n      and pc.attempt == confirmAttempt==>      and true
stale-confirm-attempt-adopts|listTakeExactAndSeen|violation|      and pc.attempt == confirmAttempt\n      and shownList == pc.list==>      and shownList == pc.list
stale-fetch-ignores-epoch|epochDropsStaleCallbacks|violation|val stale = cbEpoch != epoch or not(paired)==>val stale = not(paired)
stale-fetch-repairs|epochDropsStaleCallbacks|violation|      paired' = paired,\n      screen' = screen,\n      guardSince' = if (shouldClose) now else guardSince,==>      paired' = true,\n      screen' = screen,\n      guardSince' = if (shouldClose) now else guardSince,
stale-fetch-failed-clears-snap|epochDropsStaleCallbacks|violation|      snapList' = if (stale) snapList else 0,\n      snapReq' = if (stale) snapReq else NO_REQ,==>      snapList' = 0,\n      snapReq' = NO_REQ,
remove-no-epoch-bump|epochDropsStaleCallbacks|violation|epoch' = if (guardOk) epoch + 1 else epoch,==>epoch' = epoch,
locked-notice-shows-detail|lockScreenRedactsDetails|violation|not(locked) and (kind == "waiting" or kind == "refused")==>kind == "waiting" or kind == "refused"
quiet-push-brings-back|lockScreenRedactsDetails|violation|not(quiet) or (up and kind != "unknown")==>not(quiet) or kind != "unknown"
gone-called-signed|onlyPcOutcomeSaysSigned|violation|        ...open, closed: true, busy: false, fingerActive: false, ending: "ended",==>        ...open, closed: true, busy: false, fingerActive: false, ending: "signed",
deny-called-signed|onlyPcOutcomeSaysSigned|violation|pendingAnswerApproving' = if (ok) false else pendingAnswerApproving,==>pendingAnswerApproving' = if (ok) true else pendingAnswerApproving,
refused-called-signed|onlyPcOutcomeSaysSigned|violation|val nextEnding = if (outcome == "signed" and pendingAnswerApproving) "signed" else "ended"==>val nextEnding = if (pendingAnswerApproving) "signed" else "ended"
J

if [ -n "${ONLY:-}" ]; then awk -F'|' -v only=" $ONLY " 'index(only, " " $1 " ")' "$WORK/jobs" > "$WORK/some"; mv "$WORK/some" "$WORK/jobs"; fi
[ -s "$WORK/jobs" ] || { echo "ERROR: no such check" >&2; exit 2; }

one() {
  local n="$1" name inv want patch d out port
  IFS='|' read -r name inv want patch < <(sed -n "${n}p" "$WORK/jobs")
  d="$WORK/$name"; mkdir -p "$d"; port=$((19500 + n))
  if ! PATCH="$patch" python3 - "$d/app.qnt" <<'P'
import os, sys
s = open('formal/app.qnt', encoding='utf-8').read()
for part in filter(None, os.environ['PATCH'].split(';;')):
    a, b = (x.replace('\\n', '\n') for x in part.split('==>'))
    assert a in s, f'text to change not found: {a!r}'
    s = s.replace(a, b, 1)
open(sys.argv[1], 'w', encoding='utf-8').write(s)
P
  then echo "FAIL $name: patch does not apply"; return 1; fi
  export _JAVA_OPTIONS="${_JAVA_OPTIONS:--Xmx1600m -XX:MaxDirectMemorySize=600m -XX:ActiveProcessorCount=2}"
  out="$(cd "$d" && TMPDIR="$d" nice -n 10 $Q verify app.qnt --backend=tlc --server-endpoint="localhost:$port" --invariant="$inv" 2>&1 || true)"
  if grep -q "^\[$want\]" <<<"$out" && { [ "$want" = violation ] || grep -q ' 0 states left on queue\.' <<<"$out"; }; then
    echo "PASS $name ($inv: $want) $(grep -o '[0-9]* distinct states found, 0 states left' <<<"$out" | tail -1)"
  else
    echo "FAIL $name ($inv: wanted $want)"; tail -12 <<<"$out" | cut -c1-300; return 1
  fi
}
export -f one
total="$(wc -l < "$WORK/jobs")"
if seq "$total" | xargs -P "${JOBS:-3}" -I{} bash -c 'one {}'; then echo "OK: $total of $total checks passed"; else echo "FAILED" >&2; exit 1; fi

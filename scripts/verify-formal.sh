#!/usr/bin/env bash
# Checks the approval rules in formal/keygate.qnt: the locked spec, the full search, that the model really reaches signatures,
# and that a deliberate bug per rule is caught. Independent checks run side by side.
#   bash scripts/verify-formal.sh [--draft]     --draft: skip the spec lock (before the user has reviewed the spec)
#   JOBS=3 sets how many run at once: together at most about 10 GB and 12 cores, for a quarter of an hour.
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
$Q typecheck formal/keygate.qnt >/dev/null

# name | invariant | expected result | find ==> replace (";;" separates several)
cat > "$WORK/jobs" <<'J'
all-rules-with-phone-lock-setting-end|safety|ok|nondet phone = Set(true, false)==>nondet phone = Set(true);;nondet setting = Set(true, false)==>nondet setting = Set(true)
all-rules-with-phone-lock-setting-keep|safety|ok|nondet phone = Set(true, false)==>nondet phone = Set(true);;nondet setting = Set(true, false)==>nondet setting = Set(false)
all-rules-without-phone-lock-setting-end|safety|ok|nondet phone = Set(true, false)==>nondet phone = Set(false);;nondet setting = Set(true, false)==>nondet setting = Set(true)
all-rules-without-phone-lock-setting-keep|safety|ok|nondet phone = Set(true, false)==>nondet phone = Set(false);;nondet setting = Set(true, false)==>nondet setting = Set(false)
all-rules-warm-lock-setting-end|safety|ok|nondet phone = Set(true, false)==>nondet phone = Set(true);;nondet setting = Set(true, false)==>nondet setting = Set(true);;nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;pure val PROOFS = Set(0, 1, 2, 3)==>pure val PROOFS = Set(0, 1)
all-rules-warm-lock-setting-keep|safety|ok|nondet phone = Set(true, false)==>nondet phone = Set(true);;nondet setting = Set(true, false)==>nondet setting = Set(false);;nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;pure val PROOFS = Set(0, 1, 2, 3)==>pure val PROOFS = Set(0, 1)
reaches-warm-unlock|neverWarmUnlocked|violation|nondet phone = Set(true, false)==>nondet phone = Set(true);;nondet allowWarm = Set(false)==>nondet allowWarm = Set(true)
reaches-warm-wait-locked|neverWarmWaitLocked|violation|nondet phone = Set(true, false)==>nondet phone = Set(true);;nondet allowWarm = Set(false)==>nondet allowWarm = Set(true)
reaches-warm-wait-approved|neverWarmWaitApproved|violation|nondet phone = Set(true, false)==>nondet phone = Set(true);;nondet allowWarm = Set(false)==>nondet allowWarm = Set(true)
reaches-approval|neverApproved|violation|
reaches-window|neverWindow|violation|
reaches-window-while-locked|neverWindowLocked|violation|
reaches-several-rows|neverSeveral|violation|
reaches-second-key|neverSecondKey|violation|
reaches-row-by-window|neverRowByWindow|violation|
reaches-other-key-after-removal|neverSignedAfterManaging|violation|
reaches-phone-while-locked|neverPhoneLocked|violation|
reaches-phone-at-the-pc|neverPhoneAtPc|violation|
reaches-phone-while-a-click-waits|neverPhoneDuringHello|violation|
reaches-row-that-waits-for-unlock|neverWaitsForUnlock|violation|
reaches-row-unlocked-in-time|neverUnlockedInTime|violation|
reaches-window-from-locked-phone|neverPhoneWindow|violation|
reaches-shared-window|neverSharedUse|violation|
signs-other-request|signedAsShown|violation|how: "approved", signed: done==>how: "approved", signed: done.map(w => { ...w, r: { ...w.r, h: "hr" } })
signs-unticked-rows|signedAsShown|violation|val done = rows.filter(w => picked.contains(w.r.id) and w.r.k == k)==>val done = rows.filter(w => picked != Set() and w.r.k == k)
signs-new-arrivals|signedAsShown|violation|phone: usable(r.k, now), unlockWait: canWaitUnlock, said: -1 })),==>phone: usable(r.k, now), unlockWait: canWaitUnlock, said: -1 })), picked' = if (picked == Set() or covered(r) or locked) picked else picked.union(Set(r.id)),;;unlockWait: false, said: -1 }) } else NOSIG,\n      picked' = picked, ==>unlockWait: false, said: -1 }) } else NOSIG,\n      
one-touch-all-keys|signedAsShown|violation|val done = rows.filter(w => picked.contains(w.r.id) and w.r.k == k)==>val done = rows.filter(w => picked.contains(w.r.id))
cancel-keeps-click|signedAsShown|violation|rows' = rows.exclude(refused),\n      picked' = Set()==>rows' = rows.exclude(refused),\n      picked' = picked.exclude(refused.map(w => w.r.id))
signed-row-stays|signedAsShown|violation|rows' = rows.exclude(done)==>rows' = rows
ignores-session|windowBacked|violation|(w.s == r.s or shared(r.k)) and w.k == r.k==>w.k == r.k
shares-every-key|windowBacked|violation|(w.s == r.s or shared(r.k))==>(w.s == r.s or true)
ignores-key-and-server|windowBacked|violation|w.k == r.k and w.h == r.h and now==>now
ignores-expiry|windowBacked|violation| and now < w.until)==>);;windows.filter(w => now + 1 < w.until)==>windows
end-all-keeps-windows|windowBacked|violation|windows' = Set(),\n    grants' = Set(),==>windows' = windows,\n    grants' = Set(),
lock-setting-ignored|windowBacked|violation|windows' = if (endOnLock) Set() else windows==>windows' = windows
window-too-long|windowBounded|violation|until: now + pickedTime }==>until: now + pickedTime + 1 }
longer-than-picked|windowBounded|violation|until: now + pickedTime }==>until: now + 2 }
use-extends-window|windowBounded|violation|usedProofs' = usedProofs, windows' = windows,\n      vault' = vault, warm' = warm, real' = real,\n      arrived'==>usedProofs' = usedProofs, windows' = if (covered(r)) windows.map(w => { ...w, until: now + 2 }) else windows,\n      vault' = vault, warm' = warm, real' = real,\n      arrived'
window-for-untrusted|windowTrusted|violation| and ws.forall(w => trusted(w.r))==>
signs-non-login|loginsOnly|violation|if (login and known.contains(k)) queue==>if (known.contains(k)) queue
proof-replay|proofOnce|violation|if (usedProofs.contains(p)) "none" else signer(p)==>signer(p)
rows-survive-lock|noApprovalLocked|violation|rows' = rows.filter(w => w.phone or (not(isOpen) and warmUsable(w.r.k, now))).map(w =>\n      { ...w, pc: false, unlockWait: not(isOpen) and warmUsable(w.r.k, now) })==>rows' = rows.filter(w => w.phone or (not(isOpen) and warmUsable(w.r.k, now)))
row-while-locked|noApprovalLocked|violation|pc: not(locked), phone==>pc: true, phone
ticked-rows-open-windows|batchOnceOnly|violation|val opens = if (pickedTime != 0) done==>val opens = if (true) done;;until: now + pickedTime }==>until: now + 1 }
late-hello-signs|nothingLate|violation|val still = rows.filter(w => now + 1 < w.until)==>val still = rows.filter(w => now + 1 < w.until or picked.contains(w.r.id))
row-time-too-long|nothingLate|violation|until: now + ROW_TIME, shown: now, pc==>until: now + ROW_TIME + 1, shown: now, pc
removed-key-still-taken|managedKeys|violation|if (login and known.contains(k))==>if (login)
removal-keeps-windows|managedKeys|violation|windows' = windows.filter(w => w.k != k)==>windows' = windows
change-keeps-rows|managedKeys|violation|rows' = rows.filter(w => w.r.k != k)==>rows' = rows
change-keeps-queue|managedKeys|violation|queue' = queue.filter(r => r.k != k)==>queue' = queue
managing-signs|managedKeys|violation|last' = { ...NOSIG, managed: k }==>last' = { ...NOSIG, managed: k, how: "approved", k: k, signed: rows.filter(w => w.r.k == k) }
remove-keeps-vault-key|managedKeys|violation|val nextVaultKeys = if (removing) vault.keys.exclude(Set(k)) else vault.keys.union(Set(k))==>val nextVaultKeys = vault.keys.union(Set(k))
phone-forged-approval|signedAsShown|violation|      valid,\n==>
phone-row-stays|signedAsShown|violation|rows' = rows.exclude(Set(w)),\n      windows'==>rows' = rows,\n      windows'
vault-alone-signs|signedAsShown|violation|unlockWait: false, said: -1 }) } else NOSIG==>unlockWait: false, said: -1 }) } else if (usable(r.k, now)) { ...NOSIG, how: "phone", signed: Set({ r: r, until: now, shown: now, pc: false, phone: true, unlockWait: false, said: -1 }) } else NOSIG
unlocking-signs|signedAsShown|violation|phone: vault.paired, unlockWait: false }),\n    last' = NOSIG==>phone: vault.paired, unlockWait: false }),\n    last' = { ...NOSIG, how: "approved", signed: rows }
phone-choice-not-signed|windowBounded|violation|val valid = w.said == time==>val valid = w.said >= 0
phone-window-too-long|windowBounded|violation|until: now + time }==>until: now + time + 1 }
phone-window-for-untrusted|windowTrusted|violation|val windowAllowed = trusted(w.r) and not==>val windowAllowed = not
phone-once-opens-window|batchOnceOnly|violation|opened: time != 0==>opened: true
phone-window-despite-lock-setting|noApprovalLocked|violation|trusted(w.r) and not(locked and endOnLock)==>trusted(w.r)
lock-now-keeps-windows|windowBacked|violation|unlockWait: not(w.pc) and warmUsable(w.r.k, now) }),\n    windows' = Set(),\n    grants' = Set(),\n    picked'==>unlockWait: not(w.pc) and warmUsable(w.r.k, now) }),\n    windows' = windows,\n    grants' = Set(),\n    picked'
removed-phone-keeps-windows|windowBacked|violation|phone: false, unlockWait: false }),\n    windows' = Set(),\n    grants' = Set(),\n    last'==>phone: false, unlockWait: false }),\n    windows' = windows,\n    grants' = Set(),\n    last'
vault-end-keeps-windows|vaultBounded|violation|windows' = if (stays) windows.filter(w => now + 1 < w.until) else Set()==>windows' = windows.filter(w => now + 1 < w.until)
window-signs-while-locked|vaultBacked|violation|windows' = if (stays) windows.filter(w => now + 1 < w.until) else Set()==>windows' = windows.filter(w => now + 1 < w.until);;def covered(r) = isOpen and==>def covered(r) =
vault-end-keeps-click|vaultBacked|violation|val waiting = if (stays) picked.filter(i => still.exists(w => w.r.id == i)) else Set()==>val waiting = picked.filter(i => still.exists(w => w.r.id == i))
lock-now-keeps-click|vaultBacked|violation|    picked' = Set(),\n    chosen' = Set(),\n    last' = NOSIG,\n    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,\n    pickedTime' = 0==>    picked' = picked,\n    chosen' = chosen,\n    last' = NOSIG,\n    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,\n    pickedTime' = 0
click-while-vault-locked|vaultBacked|violation|    isOpen,\n    ws != Set()==>    ws != Set()
phone-while-vault-locked|vaultBacked|violation|else still.filter(w => w.pc or (warmStays and warmUsable(w.r.k, now + 1))).map(w =>\n        { ...w, phone: false, unlockWait: not(w.pc) and warmStays and warmUsable(w.r.k, now + 1) })==>else still;;      usable(w.r.k, now),\n==>
vault-offers-removed-key|warmBounded|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;val nextWarmKeys = if (removing) warm.keys.exclude(Set(k)) else warm.keys.union(Set(k))==>val nextWarmKeys = warm.keys.union(Set(k))
manage-extends-vault|vaultBounded|violation|vault' = { ...vault, keys: nextVaultKeys }==>vault' = { ...vault, until: now + 2, keys: nextVaultKeys }
vault-open-too-long|vaultBounded|violation|until: now + time, keys==>until: now + time + 1, keys
vault-longer-than-picked|vaultBounded|violation|until: now + time, keys==>until: now + 2, keys
use-extends-vault|vaultBounded|violation|proofUses' = proofUses, vault' = vault, warm' = warm, real' = real,\n    }\n  }==>proofUses' = proofUses, vault' = { ...vault, until: now + 2 }, warm' = warm, real' = real,\n    }\n  }
lock-now-ignored|vaultBounded|violation|warm.until > 0 implies warm.epoch < MAX_WARM_EPOCH,\n    vault' = { ...vault, until: 0, keys: Set() }==>warm.until > 0 implies warm.epoch < MAX_WARM_EPOCH,\n    vault' = vault
vault-end-ignored|vaultBounded|violation|vault' = if (stays) vault else { ...vault, until: 0, keys: Set() }==>vault' = vault
removed-phone-still-asked|pairedOnly|violation|vault' = { ...vault, paired: false }==>vault' = vault
removed-phone-keeps-rows|pairedOnly|violation|rows' = rows.filter(w => w.pc).map(w => { ...w, phone: false, unlockWait: false })==>rows' = rows
unseen-row-after-lock|rowsVisible|violation|rows' = rows.filter(w => w.phone or (not(isOpen) and warmUsable(w.r.k, now))).map(w =>==>rows' = rows.map(w =>
unseen-row-after-vault-end|rowsVisible|violation|else still.filter(w => w.pc or (warmStays and warmUsable(w.r.k, now + 1))).map(w =>==>else still.map(w =>
unseen-new-row|rowsVisible|violation|if (covered(r) or (locked and not(usable(r.k, now)) and not(canWaitUnlock))) rows==>if (covered(r)) rows
warm-extends-deadline|warmBounded|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;warm' = { ...warm, epoch: warm.epoch + 1 }==>warm' = { ...warm, until: now + WARM_TIME, epoch: warm.epoch + 1 }
phone-unlock-offers-stale-key|warmBounded|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;vault' = { ...vault, until: newUntil, keys: warm.keys }==>vault' = { ...vault, until: newUntil, keys: KEYS }
phone-unlock-ignores-epoch|vaultBounded|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;val valid = real.phoneUnlockEpoch == ep and real.phoneUnlockTime == time==>val valid = true;;ep == warm.epoch,==>
phone-unlock-altered-time|vaultBounded|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;val newUntil = minInt(now + time, warm.until)==>val newUntil = now + 2
phone-unlock-signs-row|signedAsShown|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;rows' = rows.map(w => { ...w, phone: warm.keys.contains(w.r.k), unlockWait: false }),\n      last' = { ...NOSIG, how: "phoneUnlock" }==>rows' = rows.map(w => { ...w, phone: warm.keys.contains(w.r.k), unlockWait: false }),\n      last' = { ...NOSIG, how: "phone", signed: rows }
hard-lock-keeps-warm|warmBounded|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;warm' = { ...warm, until: 0, keys: Set(), epoch: 0 }==>warm' = warm
disable-keeps-warm|warmBounded|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;warm' = { allow: false, until: 0, keys: Set(), epoch: 0 }==>warm' = { ...warm, allow: false }
unpair-keeps-warm|pairedOnly|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;warm' = { allow: false, until: 0, keys: Set(), epoch: 0 },\n    real' = { ...real, gone: true==>warm' = warm,\n    real' = { ...real, gone: true
unseen-row-when-warm-expired|rowsVisible|violation|nondet allowWarm = Set(false)==>nondet allowWarm = Set(true);;warmStays and warmUsable(w.r.k, now + 1)==>warmUsable(w.r.k, now)
J

# ONLY="name name" runs just those.
if [ -n "${ONLY:-}" ]; then awk -F'|' -v only=" $ONLY " 'index(only, " " $1 " ")' "$WORK/jobs" > "$WORK/some"; mv "$WORK/some" "$WORK/jobs"; fi
[ -s "$WORK/jobs" ] || { echo "ERROR: no such check" >&2; exit 2; }

one() {
  local n="$1" name inv want patch d out port
  IFS='|' read -r name inv want patch < <(sed -n "${n}p" "$WORK/jobs")
  d="$WORK/$name"; mkdir -p "$d"; port=$((18800 + n))
  if ! PATCH="$patch" python3 - "$d/keygate.qnt" <<'P'
import os, sys
s = open('formal/keygate.qnt', encoding='utf-8').read()
for part in filter(None, os.environ['PATCH'].split(';;')):
    a, b = (x.replace('\\n', '\n') for x in part.split('==>'))
    assert a in s, f'text to change not found: {a!r}'
    s = s.replace(a, b, 1)
open(sys.argv[1], 'w', encoding='utf-8').write(s)
P
  then echo "FAIL $name: patch does not apply"; return 1; fi
  # Quint gives each TLC 8 GB and every core on its command line. Only _JAVA_OPTIONS overrides that; JAVA_TOOL_OPTIONS does not.
  local limits="-Xmx1200m -XX:MaxDirectMemorySize=500m -XX:ActiveProcessorCount=2"
  [ "$want" = ok ] && limits="-Xmx2400m -XX:MaxDirectMemorySize=900m -XX:ActiveProcessorCount=4"
  export _JAVA_OPTIONS="${_JAVA_OPTIONS:-$limits}"
  out="$(cd "$d" && TMPDIR="$d" nice -n 10 $Q verify keygate.qnt --backend=tlc --server-endpoint="localhost:$port" --invariant="$inv" 2>&1 || true)"
  if grep -q "^\[$want\]" <<<"$out" && { [ "$want" = violation ] || grep -q ' 0 states left on queue\.' <<<"$out"; }; then
    echo "PASS $name ($inv: $want) $(grep -o '[0-9]* distinct states found, 0 states left' <<<"$out" | tail -1)"
  else
    echo "FAIL $name ($inv: wanted $want)"; tail -8 <<<"$out" | cut -c1-300; return 1
  fi
}
export -f one
total="$(wc -l < "$WORK/jobs")"
if seq "$total" | xargs -P "${JOBS:-3}" -I{} bash -c 'one {}'; then echo "OK: $total of $total checks passed"; else echo "FAILED" >&2; exit 1; fi

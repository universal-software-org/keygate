#!/usr/bin/env bash
# End-to-end test of the vault and the paired phone in the built keygate.exe, on a throwaway pipe, store and keys, run from WSL.
#
# Only the build with the `fake-hello` feature is run: it cannot touch the real store or the real pipe. Its stand-in for
# the way to the phone is a pair of files in the test folder (see src/win/fake.rs), and the test client plays the phone
# with a throwaway approval key. No Windows Hello prompt is raised, nothing is contacted, and keygate's window only opens
# for moments. Pictures of it go to .work/shots. The real screen is never locked: `fake-screen.txt` says whether the test's
# screen is, so this also runs while the PC is locked.
#
# Command ids, besides those listed in e2e-windows.sh. The main window (keygate-window): 320 Unlock or Refresh, 321 Lock
# now, 322 Remove phone, 323 and 327 the two lines of the vault's card, 311-315 the pages. The prompt (keygate-prompt): 320
# Unlock, 327 why the request cannot be approved. The hidden window (keygate), the tray: 203 Unlock, 204 Lock now, 206 Pair
# a phone. The main window: 325 the menu of unlock times.
#
# usage: scripts/e2e-phone-windows.sh   (needs ssh-keygen)
set -u
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo" || exit 1
export RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
target=x86_64-pc-windows-gnu
win=/mnt/c/Users/$(cd /mnt/c && timeout 30 /mnt/c/Windows/System32/cmd.exe /c 'echo %USERNAME%' | tr -d '\r')/AppData/Local/Temp/keygate-build
id=$RANDOM$RANDOM
pipe=keygate-test-$id
run=$win/p$id
work=$repo/.work/e2e-phone
rm -rf "$work"
mkdir -p "$work" "$run" "$repo/.work/shots" || exit 1

jobs=${CARGO_BUILD_JOBS:-4}
CARGO_TARGET_DIR=$repo/.work/target-fake nice cargo build -q -j"$jobs" --release --target $target -p keygate-win \
    --features fake-hello || exit 1
nice cargo build -q -j"$jobs" --release --target $target -p keygate-win --example testclient || exit 1
cp .work/target-fake/$target/release/keygate.exe "$win/keygate-fake.exe" || exit 1
cp "${CARGO_TARGET_DIR:-target}/$target/release/examples/testclient.exe" "$win/testclient.exe" || exit 1

failures=0
check() { # check "what" "text" "wanted substring"
    if [[ $2 == *"$3"* ]]; then
        echo "ok    $1"
    else
        echo "FAIL  $1: wanted '$3', got: $2"
        failures=$((failures + 1))
    fi
}
check_not() {
    if [[ $2 != *"$3"* ]]; then
        echo "ok    $1"
    else
        echo "FAIL  $1: did not want '$3', got: $2"
        failures=$((failures + 1))
    fi
}
winpath() { wslpath -w "$1"; }
export KEYGATE_TEST_DIR KEYGATE_TEST_SECONDS=300
KEYGATE_TEST_DIR=$(winpath "$run")
export WSLENV=KEYGATE_TEST_DIR:KEYGATE_TEST_SECONDS:KEYGATE_TEST_LIGHT
# Every Windows program runs from /mnt/c with its own time limit.
w() { (cd /mnt/c && timeout 20 "$@" 2>&1 | tr -d '\r'); }
client() { w "$win/testclient.exe" "$@"; }
ui() { client ui keygate-fake.exe "$@"; }
keygate() { w "$win/keygate-fake.exe" "$@"; }
phone() { client phone "$1" "$(winpath "$run")" "${@:2}"; }
plan() { printf '%s' "$1" >"$run/fake-hello.txt"; }
screen() { printf '%s' "$1" >"$run/fake-screen.txt"; }
asked() { grep -c asked "$run/fake-hello.log" 2>/dev/null || true; }
cancelled() { grep -c cancelled "$run/fake-hello.log" 2>/dev/null || true; }
phone_log() { tr -d '\r' <"$run/fake-phone.log" 2>/dev/null; }
asks() { phone_log | grep -c '^ask ' || true; }
log() { tr -d '\r' <"$run/log.txt" 2>/dev/null; }
exists() { [[ -e $1 ]] && echo there || echo absent; }

WM_COMMAND=273 WM_SESSION=689
win_() { ui keygate-window "$@"; }
prompt_() { ui keygate-prompt "$@"; }
post() { prompt_ post $WM_COMMAND "$1" >/dev/null; } # to the prompt
mpost() { win_ post $WM_COMMAND "$1" >/dev/null; }   # to the main window
tray() { ui keygate post $WM_COMMAND "$1" >/dev/null; sleep 0.4; }
form() { ui keygate-form "$@"; }
act() { # act ID: a button of the form, once its page has stopped ignoring it
    sleep 0.7
    form post $WM_COMMAND "$1" >/dev/null
    sleep 0.6
}
click() { # click ID: a button of the prompt, once it has stopped ignoring input
    prompt_ shown >/dev/null
    sleep 0.7
    post "$1"
    sleep 0.5
}
mclick() { # the same in the main window
    win_ shown >/dev/null
    sleep 0.7
    mpost "$1"
    sleep 0.5
}
# The vault's card. The window is opened first: a hidden one is not brought up to date.
line() {
    tray 200
    win_ shown >/dev/null
    echo "$(win_ text 323) / $(win_ text 327)"
}
shot() { prompt_ shot "$(winpath "$run/$1.bmp")" >/dev/null; }
mshot() { win_ shot "$(winpath "$run/$1.bmp")" >/dev/null; }
fshot() { form shot "$(winpath "$run/$1.bmp")" >/dev/null; }
PAIR=206 UNLOCK=320 REMOVE=322 ONCE=1001 DENY=1003 TRAY_UNLOCK=203 TRAY_LOCK=204 TIMES=325

proof() { client proof "$1" "e2e session $1"; }
sign() { # sign NAME PUBLIC HOST-SEED LEAVE-MS [tag arguments...]
    local name=$1
    shift
    (cd /mnt/c && timeout 60 "$win/testclient.exe" sign "$pipe" "$@" >"$work/$name.out" 2>&1) &
    eval "pid_$name=$!"
}
result() {
    eval "wait \$pid_$1"
    out=$(tr -d '\r' <"$work/$1.out")
}
# A check of the first 500 ms counts only if the message really came within them. So the client that sends it waits for
# the window and sends at once, in the same process.
early() { # early CLASS MESSAGE WPARAM [ID]: starts that client; it is ready when this returns
    : >"$work/early.out"
    (cd /mnt/c && timeout 40 "$win/testclient.exe" ui keygate-fake.exe "$1" early "${@:2}" >"$work/early.out" 2>&1) &
    early_pid=$!
    for _ in $(seq 200); do [[ -s $work/early.out ]] && break; sleep 0.05; done
}
early_ms() { # sets $ms: how long after the window appeared the message had been handled
    wait $early_pid
    ms=$(tr -d '\r' <"$work/early.out" | sed -n 's/^ms=//p')
}
within() { # within TRY UNDO: TRY until its message came within 500 ms of the window, at most 5 times
    for _ in 1 2 3 4 5; do
        "$1"
        [[ $ms =~ ^[0-9]+$ ]] && ((ms < 450)) && return 0
        echo "note: the message came after ${ms:-?} ms; again"
        "$2"
    done
    check "$1: the message came within 500 ms" "never" "under 500"
    return 1
}

start() {
    (cd /mnt/c && timeout 310 "$win/keygate-fake.exe" run --pipe "$pipe" >>"$work/agent.out" 2>&1) &
    agent=$!
    ui keygate wait >/dev/null
    # The window exists a moment before the broker has said what the vault is; until then the tray has nothing to unlock.
    sleep 1
}

screen unlocked
echo "== two keys, made now"
for k in a b; do ssh-keygen -q -t ed25519 -N '' -C "e2e-$k" -f "$work/key-$k" || exit 1; done
public_a=$(cut -d' ' -f2 "$work/key-a.pub")
public_b=$(cut -d' ' -f2 "$work/key-b.pub")
client hostline tower-test 20 >"$run/known_hosts"
import() { # import KEY ANSWER ARGS...: the confirm box is answered with 6 (yes)
    local key=$1 answer=$2
    shift 2
    (cd /mnt/c && timeout 20 "$win/keygate-fake.exe" import "$@" <"$work/$key" >"$work/import.out" 2>&1) &
    if [[ $answer != - ]]; then
        sleep 0.3
        ui '#32770' post $WM_COMMAND "$answer" >/dev/null
    fi
    wait $!
    tr -d '\r' <"$work/import.out"
}
check "import a pinned key" "$(import key-a 6 --comment e2e-a --host tower-test)" "imported SHA256:"
check "import a key with no server" "$(import key-b - --comment e2e-b)" "imported SHA256:"

closed_lines() { phone_log | grep -c '^closed' || true; }
unlocks() { phone_log | grep -c '^ask-unlock' || true; }
screen_locks() {
    screen locked
    ui keygate post $WM_SESSION 7 >/dev/null
    sleep 0.3
}
screen_unlocks() {
    screen unlocked
    ui keygate post $WM_SESSION 8 >/dev/null
    sleep 0.3
}

echo "== locked at start, with no vault and no phone"
plan approve
start
tray 200
check "the window opens" "$(win_ shown)" "shown"
check "the line says it is locked" "$(line)" "Keygate is locked"
check_not "and names no phone" "$(line)" "also go to"
check "the button names the time" "$(win_ text $UNLOCK)" "Unlock for 20 hours"
tray $PAIR
sleep 0.3
check "no pairing while locked" "$(form gone)" "gone"
mpost 314
sleep 0.3
check_not "no keys to look at while locked" "$(win_ text 400)" "e2e-a"
mpost 313
sleep 0.3
check "nor History" "$(win_ text 400)" "No request waits."
mshot vault-none
mpost 2

echo "== a request while locked waits, and unlocking approves nothing"
sign waiting "$public_a" 20 0 -o "Tag=$(proof 1)"
check "the prompt comes up" "$(prompt_ shown)" "shown"
sleep 0.7
check "it says what is missing" "$(prompt_ text 327)" "Unlock it first"
check "it cannot be approved" "$(prompt_ enabled $ONCE)" "no control"
check "it can be denied" "$(prompt_ enabled $DENY)" "enabled=true"
shot vault-waiting
tray 200
check "the locked window lists it" "$(win_ text 400)" "tower"
check "with Deny" "$(win_ enabled $DENY)" "enabled=true"
mshot locked-waiting
mpost 2
before=$(asked)
click $UNLOCK
check "the first Unlock: a touch per key and the vault's" "$(($(asked) - before))" "3"
check "a vault with no phone is written" "$(exists "$run/vault.bin")" "there"
check "the line says until when" "$(line)" "Unlocked until"
check "the row still waits" "$(prompt_ rows 1)" "1 rows"
click $ONCE
result waiting
check "Once signs it" "$out" "signature verifies"
check "with its own touch" "$(($(asked) - before))" "4"

echo "== another time"
tray 200
before=$(asked)
mclick $TIMES
ui '#32768' shown >/dev/null
# With the keyboard: the second, 4 hours.
for key in 40 40 13; do ui '#32768' post 256 $key >/dev/null; done
sleep 0.5
check "one touch refreshes" "$(($(asked) - before))" "1"
tray 200
check "the button offers that time again" "$(win_ text $UNLOCK)" "Refresh for 4 hours"
mpost 2
check "and it is remembered" "$(cat "$run/unlock-hours.txt")" "4"

echo "== pairing"
vault_before=$(sha256sum "$run/vault.bin")
before=$(asked)
tray $PAIR
check "Pair a phone shows the form" "$(form shown)" "shown"
code=$(phone pair TestPhone)
check "a code is made" "$code" "-"
check "the confirmation asks about the code" "$(form text 620)" "code on your phone"
check "it shows the phone" "$(form text 622)" "TestPhone"
check "and the same code" "$(form text 621)" "$code"
check "and when to pair" "$(form text 622)" "no coding agents run"
fshot pair-confirm
check "no Hello before Confirm" "$(asked)" "$before"
act 2
check "Cancel closes it" "$(form gone)" "gone"
check "and writes nothing" "$(sha256sum "$run/vault.bin")" "$vault_before"
tray $PAIR
code=$(phone pair TestPhone)
check "after Cancel the phone can ask again" "$(form shown)" "shown"
act 2
form gone >/dev/null
try_confirm() {
    tray $PAIR
    early keygate-form $WM_COMMAND 606 606
    code=$(phone pair TestPhone)
    early_ms
}
undo_confirm() { # a late click may have paired it
    sleep 0.7
    if [[ $(phone_log | tail -1) == "paired TestPhone" ]]; then
        tray 200
        mpost 315
        mclick $REMOVE
        act 606
        mpost 2
    else
        form post $WM_COMMAND 2 >/dev/null
    fi
    form gone >/dev/null
    before=$(asked)
}
within try_confirm undo_confirm && check "Confirm in the first 500 ms is ignored" "$(asked)" "$before"
act 606
check "Confirm pairs" "$(form gone)" "gone"
check "with one touch" "$(($(asked) - before))" "1"
check "the phone's side is told" "$(phone_log)" "paired TestPhone"
check "the line names the phone" "$(line)" "Requests also go to TestPhone"
mshot vault-unlocked
mpost 2

echo "== a request is on the PC and on the phone"
before=$(asked)
sign once "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1
check "the phone is asked" "$(asks)" "1"
check "and the prompt comes up" "$(prompt_ shown)" "shown"
check "where it can be approved too" "$(prompt_ enabled $ONCE)" "enabled=true"
shot both-row
phone forge 0
sleep 0.3
check "a forged approval does nothing" "$(closed_lines)" "0"
phone approve 0
result once
check "the phone's approval signs" "$out" "signature verifies"
check "with no Hello at the PC" "$(asked)" "$before"
check "the row is closed on the phone" "$(phone_log)" "closed 0 signed"
check "and on the PC" "$(prompt_ hidden)" "hidden"

echo "== the phone approves while Hello is up"
plan hang
before=$(cancelled)
sign raced "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ shown >/dev/null
click $ONCE
phone approve 0
result raced
check "the phone's approval signs" "$out" "signature verifies"
sleep 0.3
check "and the prompt is closed" "$(($(cancelled) - before))" "1"
plan approve

echo "== a window from the phone"
sign first "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1
phone approve 3600
result first
check "window: first signature" "$out" "signature verifies"
before=$(asks)
sign second "$public_a" 20 0 -o "Tag=$(proof 1)"
result second
check "window: the next is signed" "$out" "signature verifies"
check "window: without asking the phone" "$(asks)" "$before"

echo "== deny on the phone"
sign denied "$public_b" 21 0 -o "Tag=$(proof 2)"
sleep 1
phone deny
result denied
check "deny on the phone refuses" "$out" "refused"

echo "== Lock now"
tray $TRAY_LOCK
before=$(unlocks)
asked_phone=$(asks)
sign locked_row "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1
check "the windows ended: the same session waits" "$(prompt_ rows 1)" "1 rows"
check "the phone is asked to unlock" "$(($(unlocks) - before))" "1"
check "and nothing about the request" "$(asks)" "$asked_phone"
check "the line says it is locked" "$(line)" "Keygate is locked"
mpost 2
sleep 0.7
check "and the row why it waits" "$(prompt_ text 327)" "Unlock it first"
click $UNLOCK
sleep 0.5
check "once unlocked the phone has the request" "$(($(asks) - asked_phone))" "1"
closed=$(closed_lines)
before=$(unlocks)
tray $TRAY_LOCK
sleep 0.3
check "Lock now takes it off the phone" "$(($(closed_lines) - closed))" "1"
check "and asks it to unlock" "$(($(unlocks) - before))" "1"
check "it still waits at the PC" "$(prompt_ rows 1)" "1 rows"
click $DENY
result locked_row
check "and is denied there" "$out" "refused"

echo "== the screen locks"
tray $TRAY_UNLOCK
sleep 0.5
screen_locks
before=$(asked)
sign away "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1
phone approve 0
result away
check "screen locked: signed from the phone" "$out" "signature verifies"
check "with no Hello at the PC" "$(asked)" "$before"
sign later "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1
check "no row on a locked screen" "$(prompt_ hidden)" "hidden"
screen_unlocks
check "unlocking the screen brings it to the PC" "$(prompt_ shown)" "shown"
click $DENY
result later
check "and it is denied there" "$out" "refused"

echo "== vault and screen locked"
tray $TRAY_LOCK
screen_locks
before=$(asks)
sign closed "$public_a" 20 0 -o "Tag=$(proof 1)"
result closed
check "refused at once" "$out" "refused"
check "and the phone is told why" "$(phone_log | tail -1)" "missing locked=true"
check "but not asked" "$(asks)" "$before"
screen_unlocks
tray 200
mpost 313
sleep 0.3
check "no History while locked" "$(win_ text 400)" "No request waits."
tray $TRAY_UNLOCK
sleep 0.5
mpost 313
sleep 0.3
listed=$(win_ text 400)
check "unlocked, History says who decided" "$listed" "on the phone"
check "History: refused because locked" "$listed" "Refused: Keygate was locked"
check "History: denied on the phone" "$listed" "Denied on the phone"
mshot vault-history
mpost 2
tray $TRAY_LOCK

echo "== Hello for the vault: cancelled, and up"
plan deny
tray $TRAY_UNLOCK
sleep 0.5
check "a cancelled touch says so" "$(line)" "Windows Hello was cancelled."
mshot vault-problem
plan hang
before=$(cancelled)
mclick $UNLOCK
check "Hello up: no second unlock" "$(win_ enabled $UNLOCK)" "enabled=false"
tray $TRAY_LOCK
check "Lock now stops it" "$(($(cancelled) - before))" "1"
check "and the line says so" "$(line)" "Keygate is locked"
mpost 2
plan approve

echo "== a restart"
tray 202
wait $agent
check "keygate quits" "$?" "0"
start
check "the vault is locked again" "$(line)" "Keygate is locked"
check "the time is still the one picked" "$(win_ text $UNLOCK)" "Unlock for 4 hours"
before=$(asked)
mclick $UNLOCK
check "one touch opens it again" "$(($(asked) - before))" "1"
check "open, and the phone is still paired" "$(line)" "Requests also go to TestPhone"

echo "== removing the phone"
tray $TRAY_LOCK
tray 200
mpost 315
sleep 0.3
check_not "not to be seen while locked" "$(win_ text 400)" "TestPhone"
tray $TRAY_UNLOCK
sleep 0.5
mpost 315
sleep 0.3
check "the Phone page names it" "$(win_ text 400)" "TestPhone"
mshot phone-page
plan hang
before=$(cancelled)
mclick $UNLOCK
check "Hello up: no removal" "$(win_ enabled $REMOVE)" "enabled=false"
tray $TRAY_LOCK
check "Lock now stops it" "$(($(cancelled) - before))" "1"
plan approve
tray $TRAY_UNLOCK
sleep 0.5
tray 200
mpost 315
sleep 0.4
check "Remove button is clickable (not covered by list)" "$(win_ clickable $REMOVE)" "clickable=true"
mclick $REMOVE
check "it asks first" "$(form text 620)" "TestPhone"
fshot phone-remove
before=$(asked)
act 606
check "removed" "$(form gone)" "gone"
check "with one touch" "$(($(asked) - before))" "1"
check "the vault stays" "$(exists "$run/vault.bin")" "there"
sleep 0.3
check_not "the line names no phone" "$(line)" "also go to"
check "the phone's side is told" "$(phone_log | tail -1)" "paired none"
mshot phone-removed
tray $TRAY_LOCK
before=$(asked)
mclick $UNLOCK
check "one touch still opens it" "$(($(asked) - before))" "1"
check "open" "$(line)" "Unlocked until"
mpost 2

echo "== the light theme"
tray 202
wait $agent
export KEYGATE_TEST_LIGHT=1
pipe=$pipe-l
start
sign light_locked "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ shown >/dev/null
sleep 0.7
shot vault-waiting-light
click $DENY
result light_locked
tray $TRAY_UNLOCK
sleep 0.5
tray $PAIR
code=$(phone pair TestPhone)
form shown >/dev/null
fshot pair-confirm-light
act 606
sign light "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1
shot both-row-light
phone approve 0
result light
check "light: signed from the phone" "$out" "signature verifies"
tray 202
wait $agent
unset KEYGATE_TEST_LIGHT

text=$(log)
echo "== log"
echo "$text"
check_not "no proof in the log" "$text" "kg1."
check_not "no command line in the log" "$text" ".exe"
check_not "no code in the log" "$text" "$code"
check_not "the agent reported no problem" "$(tr -d '\r' <"$work/agent.out")" "could not"

cp "$run"/*.bmp "$repo/.work/shots/" 2>/dev/null
rm -rf "$run"
echo
echo "$failures failures"
[[ $failures == 0 ]]

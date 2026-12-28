#!/usr/bin/env bash
# End-to-end test of phone approval through the real keygate-bridge.exe, on a throwaway pipe, store and keys, run from WSL.
#
# Only the build of keygate.exe with `fake-hello` and the build of the bridge with `test-net` are run: they cannot touch
# the real store, the real pipe, Tailscale or Google. The bridge listens on 127.0.0.1 only; `testphone` speaks to it over
# TLS with throwaway keys and also plays Google for its pushes. No Windows Hello prompt is raised, nothing leaves the PC,
# and keygate's windows only open for moments. Pictures of them go to .work/shots. The real screen is never locked.
#
# Command ids, besides those in e2e-phone-windows.sh: 315 the Phone page, 324 Pair a phone (main window).
#
# usage: scripts/e2e-bridge-windows.sh   (needs ssh-keygen and openssl)
set -u
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo" || exit 1
export RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
target=x86_64-pc-windows-gnu
win=/mnt/c/Users/$(cd /mnt/c && timeout 30 /mnt/c/Windows/System32/cmd.exe /c 'echo %USERNAME%' | tr -d '\r')/AppData/Local/Temp/keygate-build
id=$RANDOM$RANDOM
pipe=keygate-test-$id
run=$win/b$id
bin=$run/bin
work=$repo/.work/e2e-bridge
rm -rf "$work"
mkdir -p "$work" "$bin" "$repo/.work/shots" || exit 1

jobs=${CARGO_BUILD_JOBS:-4}
CARGO_TARGET_DIR=$repo/.work/target-fake nice cargo build -q -j"$jobs" --release --target $target -p keygate-win \
    --features fake-hello || exit 1
CARGO_TARGET_DIR=$repo/.work/target-fake nice cargo build -q -j"$jobs" --release --target $target -p keygate-bridge \
    --features test-net || exit 1
nice cargo build -q -j"$jobs" --release --target $target -p keygate-win --example testclient || exit 1
nice cargo build -q -j"$jobs" --release --target $target -p keygate-bridge --example testphone || exit 1
cp .work/target-fake/$target/release/keygate.exe "$bin/keygate-fake.exe" || exit 1
cp .work/target-fake/$target/release/keygate-bridge.exe "$bin/" || exit 1
cp "${CARGO_TARGET_DIR:-target}/$target/release/examples/"{testclient,testphone}.exe "$bin/" || exit 1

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
dir=$(winpath "$run")
# A free port is taken for granted: the bridge says so on its form if it is not.
port=$((20000 + RANDOM % 20000))
export KEYGATE_TEST_DIR=$dir KEYGATE_TEST_SECONDS=250 KEYGATE_TEST_BRIDGE=1 KEYGATE_TEST_BRIDGE_PORT=$port
export KEYGATE_TEST_PUSH_URL= KEYGATE_TEST_UNFORWARDED=
export WSLENV=KEYGATE_TEST_DIR:KEYGATE_TEST_SECONDS:KEYGATE_TEST_BRIDGE:KEYGATE_TEST_BRIDGE_PORT:KEYGATE_TEST_PUSH_URL
# Every Windows program runs from /mnt/c with its own time limit.
w() { (cd /mnt/c && timeout 40 "$@" 2>&1 | tr -d '\r'); }
client() { w "$bin/testclient.exe" "$@"; }
ui() { client ui keygate-fake.exe "$@"; }
keygate() { w "$bin/keygate-fake.exe" "$@"; }
phone() { w "$bin/testphone.exe" "$1" "$dir" "${@:2}"; }
plan() { printf '%s' "$1" >"$run/fake-hello.txt"; }
screen() { printf '%s' "$1" >"$run/fake-screen.txt"; }
# keygate lists keys by their public halves, which are new each run.
sort_keys() { sed 's/keys e2e-b e2e-a;/keys e2e-a e2e-b;/'; }
log() { tr -d '\r' <"$run/log.txt" 2>/dev/null; }
pushes() { grep -c 'messages:send' "$run/push.log" 2>/dev/null || true; }
exists() { [[ -e $1 ]] && echo there || echo absent; }
# This run's processes only, told apart by their folder.
ps_run() {
    w /mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe -NoProfile -NonInteractive -Command "
Add-Type 'using System; using System.Runtime.InteropServices; using System.Text; public class KGProc { [DllImport(\"kernel32.dll\")] public static extern IntPtr OpenProcess(uint a, bool i, int p); [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode)] public static extern bool QueryFullProcessImageName(IntPtr h, uint f, StringBuilder b, ref int s); [DllImport(\"kernel32.dll\")] public static extern bool TerminateProcess(IntPtr h, uint c); [DllImport(\"kernel32.dll\")] public static extern bool CloseHandle(IntPtr h); public static string PathOf(int pid) { var h = OpenProcess(0x1000, false, pid); if (h == IntPtr.Zero) return \"\"; try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : \"\"; } finally { CloseHandle(h); } } public static void Kill(int pid) { var h = OpenProcess(0x0001, false, pid); if (h != IntPtr.Zero) { try { TerminateProcess(h, 1); } finally { CloseHandle(h); } } } }'
Get-Process '$1' -ErrorAction SilentlyContinue | Where-Object { [KGProc]::PathOf(\$_.Id) -like '*\\b$id\\bin\\*' } $2" </dev/null
}
kill_run() { ps_run "$1" '| ForEach-Object { [KGProc]::Kill($_.Id) }' >/dev/null; }
bridges() { ps_run keygate-bridge '| Measure-Object | ForEach-Object Count'; }

WM_COMMAND=273
win_() { ui keygate-window "$@"; }
prompt_() { ui keygate-prompt "$@"; }
post() { win_ post $WM_COMMAND "$1" >/dev/null; } # to the main window
tray() { ui keygate post $WM_COMMAND "$1" >/dev/null; sleep 0.5; }
form() { ui keygate-form "$@"; }
act() { # act ID: a button of the form, once its page has stopped ignoring it
    sleep 0.7
    form post $WM_COMMAND "$1" >/dev/null
    sleep 0.6
}
click() { # click ID: a button of the prompt, once it has stopped ignoring input
    prompt_ shown >/dev/null
    sleep 0.7
    prompt_ post $WM_COMMAND "$1" >/dev/null
    sleep 0.5
}
mclick() { # the same in the main window
    win_ shown >/dev/null
    sleep 0.7
    post "$1"
    sleep 0.5
}
shot() { win_ shot "$(winpath "$run/$1.bmp")" >/dev/null; }
fshot() { form shot "$(winpath "$run/$1.bmp")" >/dev/null; }
qr_text() { # the QR code's text once the form shows one
    local text=
    for _ in $(seq 20); do
        text=$(form text 690 2>/dev/null)
        [[ $text == keygate-pair-1* ]] && break
        sleep 0.2
    done
    printf '%s' "$text"
}
scan() { # scan NAME: the phone scans the code and waits for the PC
    (cd /mnt/c && timeout 60 "$bin/testphone.exe" pair "$dir" "$(qr_text)" >"$work/$1.out" 2>&1) &
    eval "pid_$1=$!"
    sleep 1.5
}
REMOVE=322 UNLOCK=320 PHONE_PAGE=315 PAIR=324 DENY=1003 TRAY_UNLOCK=203 TRAY_LOCK=204 TRAY_PAIR=206 QUIT=202
WM_SESSION=689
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
unlock() {
    tray $TRAY_UNLOCK
    sleep 0.5
}
asked() { grep -c asked "$run/fake-hello.log" 2>/dev/null || true; }
quiet() { grep messages:send "$run/push.log" 2>/dev/null | grep -c '"priority":"NORMAL"' || true; }

proof() { client proof "$1" "e2e session $1"; }
sign() { # sign NAME PUBLIC HOST-SEED LEAVE-MS [tag arguments...]
    local name=$1
    shift
    (cd /mnt/c && timeout 60 "$bin/testclient.exe" sign "$pipe" "$@" >"$work/$name.out" 2>&1) &
    eval "pid_$name=$!"
}
result() {
    eval "wait \$pid_$1"
    out=$(tr -d '\r' <"$work/$1.out")
}
start() {
    (cd /mnt/c && timeout 260 "$bin/keygate-fake.exe" run --pipe "$pipe" >>"$work/agent.out" 2>&1) &
    agent=$!
    ui keygate wait >/dev/null
    sleep 0.3
}

screen unlocked
echo "== a stand-in for Google, and a throwaway service account"
(cd /mnt/c && timeout 330 "$bin/testphone.exe" push-server "$dir" >"$work/push.out" 2>&1) &
push_server=$!
for _ in $(seq 50); do [[ -s $run/push-url ]] && break; sleep 0.2; done
export KEYGATE_TEST_PUSH_URL
KEYGATE_TEST_PUSH_URL=$(cat "$run/push-url")
check "the stand-in listens on this PC only" "$KEYGATE_TEST_PUSH_URL" "http://127.0.0.1:"
key=$(openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null | awk '{printf "%s\\n", $0}')
printf '{"type":"service_account","project_id":"keygate-test","client_email":"push@keygate-test.iam","private_key":"%s"}' \
    "$key" >"$run/push-service-account.json"

echo "== two keys, made now"
for k in a b; do ssh-keygen -q -t ed25519 -N '' -C "e2e-$k" -f "$work/key-$k" || exit 1; done
public_a=$(cut -d' ' -f2 "$work/key-a.pub")
public_b=$(cut -d' ' -f2 "$work/key-b.pub")
client hostline tower-test 20 >"$run/known_hosts"
import() { # import KEY ANSWER ARGS...: the confirm box is answered with 6 (yes)
    local key=$1 answer=$2
    shift 2
    (cd /mnt/c && timeout 20 "$bin/keygate-fake.exe" import "$@" <"$work/$key" >"$work/import.out" 2>&1) &
    if [[ $answer != - ]]; then
        sleep 0.3
        ui '#32770' post $WM_COMMAND "$answer" >/dev/null
    fi
    wait $!
    tr -d '\r' <"$work/import.out"
}
check "import a pinned key" "$(import key-a 6 --comment e2e-a --host tower-test)" "imported SHA256:"
check "import a key with no server" "$(import key-b - --comment e2e-b)" "imported SHA256:"

echo "== no phone: no bridge runs"
plan approve
start
check "no bridge process" "$(bridges)" "0"
tray $TRAY_PAIR
check "no pairing while the vault is locked" "$(form gone)" "gone"
unlock
tray 200
win_ shown >/dev/null
mclick $PHONE_PAGE
check "the Phone page offers to pair" "$(win_ text $PAIR)" "Pair a phone"
shot bridge-phone-page

echo "== the QR code, and closing it"
mclick $PAIR
check "the form opens" "$(form shown)" "shown"
code_text=$(qr_text)
check "with a code for this port" "$code_text" "keygate-pair-1|127.0.0.1:$port|"
check "and what to do" "$(form text 621)" "Scan this code"
fshot bridge-qr
check "a bridge runs while pairing" "$(bridges)" "1"
check "its certificate is kept" "$(exists "$run/bridge-cert")" "there"
act 2
check "Cancel closes it" "$(form gone)" "gone"
sleep 0.5
check "and the bridge ends" "$(bridges)" "0"
check "and its certificate goes" "$(exists "$run/bridge-cert")" "absent"

echo "== pairing"
tray $TRAY_PAIR
new_text=$(qr_text)
check_not "a new code each time" "$new_text" "${code_text##*|}"
before=$(asked)
scan paired
check "the confirmation shows the phone" "$(form text 622)" "TestPhone"
shown_code=$(form text 621)
phones_code=$(sed -n 's/^code //p' "$work/paired.out" | tr -d '\r')
check "with the phone's code" "$shown_code" "$phones_code"
fshot bridge-confirm
act 606
result paired
check "the phone is told it was confirmed" "$out" "pairing confirmed"
check "with one touch" "$(($(asked) - before))" "1"
check "the vault is written" "$(exists "$run/vault.bin")" "there"
listed=$(phone list | sort_keys)
check "the phone lists what there is" "$listed" "vault open; requests 0; keys e2e-a e2e-b; refused none; unlock no"
check "the phone registers for pushes" "$(phone push-token e2e-push-token)" "Ok"

echo "== a request is on the PC and on the phone"
tray 200
sleep 0.5
check_not "notifications are set up" "$(win_ text 400)" "otifications"
post 2
before=$(pushes)
sign once "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1.5
check "one push" "$(($(pushes) - before))" "1"
check "that says only that something waits" "$(grep messages:send "$run/push.log" | tail -1)" '"data":{"keygate":"waiting"}'
check_not "no key in the push" "$(cat "$run/push.log")" "e2e-a"
check "the prompt is up too" "$(prompt_ shown)" "shown"
check "the phone sees it" "$(phone list)" "requests 1"
check "a forged approval is not accepted" "$(phone forge 0)" "outcome Some(NotAccepted)"
check "a stretched one neither" "$(phone stretch 3600)" "outcome Some(NotAccepted)"
check "Once from the phone" "$(phone approve 0)" "outcome Some(Signed)"
result once
check "signs" "$out" "signature verifies"
check "and the row leaves the PC" "$(prompt_ hidden)" "hidden"
sleep 1
check "what the phone answered needs no second push" "$(($(pushes) - before))" "1"

echo "== an hour from the phone, and a denial"
sign first "$public_a" 20 0 -o "Tag=$(proof 1)"
sleep 1
check "1 hour from the phone" "$(phone approve 3600)" "outcome Some(Signed)"
result first
check "window: first signature" "$out" "signature verifies"
sign second "$public_a" 20 0 -o "Tag=$(proof 1)"
result second
check "window: the next is signed without the phone" "$out" "signature verifies"
sign denied "$public_b" 21 0 -o "Tag=$(proof 2)"
sleep 1
check "deny on the phone" "$(phone deny)" "outcome Some(Refused)"
result denied
check "refuses" "$out" "refused"

echo "== the bridge dies and comes back"
sign kept "$public_b" 21 0 -o "Tag=$(proof 2)"
sleep 1
kill_run keygate-bridge
sleep 3
check "a new bridge runs" "$(bridges)" "1"
check "and has the waiting request" "$(phone list)" "requests 1"
check "which can be approved" "$(phone approve 0)" "outcome Some(Signed)"
result kept
check "and signs" "$out" "signature verifies"

echo "== answered at the PC: the phone is told to look again"
before=$(pushes)
before_quiet=$(quiet)
sign atpc "$public_b" 21 0 -o "Tag=$(proof 2)"
sleep 1
check "the phone has it" "$(phone list)" "requests 1"
click $DENY
result atpc
check "denied at the PC" "$out" "refused"
sleep 1
check "gone from the phone" "$(phone list)" "requests 0"
check "with a second push" "$(($(pushes) - before))" "2"
check "a quiet one" "$(($(quiet) - before_quiet))" "1"

echo "== the vault locked, the screen not: the phone asks for the unlock"
tray $TRAY_LOCK
before=$(pushes)
sign waits "$public_a" 20 0 -o "Tag=$(proof 3)"
sleep 1.5
check "one push" "$(($(pushes) - before))" "1"
check "the phone is told to unlock, and nothing else" "$(phone list | sort_keys)" "vault closed; requests 0; keys e2e-a e2e-b; refused none; unlock asked"
click $UNLOCK
sleep 1
check "after the unlock it has the request" "$(phone list)" "requests 1"
check "and asks for no unlock" "$(phone list)" "unlock no"
check "which it can approve" "$(phone approve 0)" "outcome Some(Signed)"
result waits
check "and signs" "$out" "signature verifies"

echo "== withdrawn by Lock now, and asked again"
sign again "$public_a" 20 0 -o "Tag=$(proof 3)"
sleep 1
before_quiet=$(quiet)
tray $TRAY_LOCK
sleep 1
check "Lock now takes it off the phone" "$(phone list)" "requests 0"
check "and asks for the unlock" "$(phone list)" "unlock asked"
check "with a quiet push for what went" "$(($(quiet) - before_quiet))" "1"
click $UNLOCK
sleep 1
check "the same request is asked again" "$(phone list)" "requests 1"
check "and approved" "$(phone approve 0)" "outcome Some(Signed)"
result again
check "and signs" "$out" "signature verifies"

echo "== denied at the locked PC: the phone stops asking for the unlock"
tray $TRAY_LOCK
sign over "$public_a" 20 0 -o "Tag=$(proof 5)"
sleep 1
check "it asks for the unlock" "$(phone list)" "unlock asked"
kill_run keygate-bridge
sleep 3
check "a new bridge asks for it too" "$(phone list)" "unlock asked"
click $DENY
result over
check "denied at the PC" "$out" "refused"
sleep 0.5
check "nothing is asked any more" "$(phone list)" "unlock no"

echo "== the vault and the screen locked"
screen_locks
before=$(pushes)
sign closed "$public_a" 20 0 -o "Tag=$(proof 4)"
result closed
check "refused at once" "$out" "refused"
sleep 1
check "and the phone can see why" "$(phone list | sort_keys)" "vault closed; requests 0; keys e2e-a e2e-b; refused locked=true; unlock no"
check "with one push" "$(($(pushes) - before))" "1"
screen_unlocks

echo "== removing the phone"
unlock
tray 200
mclick $PHONE_PAGE
before=$(asked)
mclick $REMOVE
act 606
check "removed" "$(form gone)" "gone"
check "with one touch" "$(($(asked) - before))" "1"
sleep 1
check "the bridge ends" "$(bridges)" "0"
check "its certificate goes" "$(exists "$run/bridge-cert")" "absent"
check "and the push token" "$(exists "$run/push-token")" "absent"
check "the phone gets no answer" "$(phone list)" "error: no answer"
post 2

echo "== Tailscale does not forward, the light theme, and quitting with a phone"
tray $QUIT
wait $agent
export KEYGATE_TEST_UNFORWARDED=1 KEYGATE_TEST_LIGHT=1
export WSLENV=$WSLENV:KEYGATE_TEST_UNFORWARDED:KEYGATE_TEST_LIGHT
pipe=$pipe-l
start
unlock
tray $TRAY_PAIR
scan again
# The phone's keys are in: close that, and look at the page as it first comes.
act 2
result again
check "a refused phone is told so" "$out" "pairing Some(Refused)"
tray $TRAY_PAIR
qr_text >/dev/null
check "the form gives the one command" "$(form text 613)" "tailscale serve --bg --tcp=7390 tcp://127.0.0.1:7390"
fshot bridge-qr-unforwarded-light
scan last
act 606
result last
check "paired again" "$out" "pairing confirmed"
check "one bridge" "$(bridges)" "1"
tray $QUIT
wait $agent
check "keygate quits" "$?" "0"
sleep 1
check "and no bridge is left" "$(bridges)" "0"

echo "== keygate is killed"
start
sleep 1
check "the paired phone's bridge is back" "$(bridges)" "1"
kill_run keygate-fake
wait $agent
sleep 1
check "and ends with keygate, however that ends" "$(bridges)" "0"

text=$(log)
echo "== log"
echo "$text"
check_not "no proof in the log" "$text" "kg1."
check_not "no command line in the log" "$text" ".exe"
check_not "no code in the log" "$text" "$phones_code"
check_not "no secret in the log" "$text" "${code_text##*|}"
check_not "the agent reported no problem" "$(tr -d '\r' <"$work/agent.out")" "could not"

: >"$run/push-stop"
wait $push_server
check "nothing of this run is left" "$(ps_run '*' '| Measure-Object | ForEach-Object Count')" "0"
cp "$run"/*.bmp "$repo/.work/shots/" 2>/dev/null
rm -rf "$run"
echo
echo "$failures failures"
[[ $failures == 0 ]]

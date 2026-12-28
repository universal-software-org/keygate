#!/usr/bin/env bash
# End-to-end test of the built keygate.exe on a throwaway pipe, store and keys, run from WSL.
#
# The signing tests use the build with the `fake-hello` feature, which cannot touch the real store or the real pipe.
# keygate's window really opens (for moments) and is clicked by the test client. No Windows Hello prompt is raised and no
# server outside this machine is contacted. Pictures of the window go to .work/shots.
#
# The clicks are WM_COMMAND messages. The prompt (class keygate-prompt, see src/win/prompt.rs):
#   row n (0 is the oldest): 1000+10n the tick (large: the request's text), 1001+10n once, 1002+10n allow for a time,
#   1003+10n deny, 1004+10n the menu of times, 1005+10n open a row of the list
#   301 allow the ticked once, 302 deny all, 326 back to the list, 2 Esc or the X; 400 the command or the list
# The main window (class keygate-window, see src/win/window.rs): 303 end all, 311-315 the pages, 2 Esc; 400 is the list,
#   whose text is what the page shows. The hidden window (class keygate) takes the tray menu's 200 open, 201 end all,
#   202 quit.
# Keys page: 314 the page, 304 New key, 305 Import key; key n: 3000+10n copy, 3001+10n edit, 3002+10n remove; removed key
#   n: 5000+10n restore. The form (class keygate-form): 601 name, 602 lock tick, 612 default time, 603 backup tick, 604
#   path (backup file or file to import), 605 browse, 606 the page's action, 607 copy, 608 delete the file, 609 public
#   key, 610 message, 620 heading, 700+n server ticks, 2 Cancel or Close (see src/win/form.rs).
#
# usage: scripts/e2e-windows.sh   (needs ssh-keygen, python3 with paramiko for the ssh.exe part)
set -u
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo" || exit 1
export RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
target=x86_64-pc-windows-gnu
win=/mnt/c/Users/$(cd /mnt/c && timeout 30 /mnt/c/Windows/System32/cmd.exe /c 'echo %USERNAME%' | tr -d '\r')/AppData/Local/Temp/keygate-build
openssh="/mnt/c/Program Files/OpenSSH"
id=$RANDOM$RANDOM
pipe=keygate-test-$id
run=$win/t$id
work=$repo/.work/e2e
rm -rf "$work"
mkdir -p "$work" "$run" || exit 1

cargo build -q -j6 --release --target $target -p keygate-win || exit 1
CARGO_TARGET_DIR=$repo/.work/target-fake cargo build -q -j6 --release --target $target -p keygate-win --features fake-hello ||
    exit 1
cargo build -q -j6 --release --target $target -p keygate-win --example testclient || exit 1
cp "${CARGO_TARGET_DIR:-target}/$target/release/keygate.exe" "$win/keygate.exe" || exit 1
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
export KEYGATE_TEST_DIR KEYGATE_TEST_SECONDS=200
KEYGATE_TEST_DIR=$(winpath "$run")
export WSLENV=KEYGATE_TEST_DIR:KEYGATE_TEST_SECONDS:KEYGATE_TEST_LIGHT
# Every Windows program runs from /mnt/c with its own time limit.
w() { (cd /mnt/c && timeout 20 "$@" 2>&1 | tr -d '\r'); }
client() { w "$win/testclient.exe" "$@"; }
ui() { client ui keygate-fake.exe "$@"; }
keygate() { w "$win/keygate-fake.exe" "$@"; }
# The folder of the running agent's stand-in for Hello.
hello_dir=$run
# The test build's screen is unlocked whatever the real one is; the tests lock it with window messages.
printf 'unlocked' >"$run/fake-screen.txt"
plan() { printf '%s' "$1" >"$hello_dir/fake-hello.txt"; }
asked() { grep -c asked "$hello_dir/fake-hello.log" || true; }
hello_log() { tr -d '\r' <"$hello_dir/fake-hello.log" 2>/dev/null | tr '\n' ' '; }

WM_CLOSE=16
WM_COMMAND=273
WM_SYSCOMMAND=274 SC_MINIMIZE=61472
WM_MOUSEWHEEL=522
WM_SESSION=689
ONCE=1001 WINDOW=1002 DENY=1003 MORE=1004 OPEN=1005 ESC=2
APPROVE_TICKED=301 DENY_ALL=302 END_WINDOWS=303 BACK=326 LIST=400
prompt_() { ui keygate-prompt "$@"; }
win_() { ui keygate-window "$@"; }
post() { prompt_ post $WM_COMMAND "$1" >/dev/null; }  # to the prompt
mpost() { win_ post $WM_COMMAND "$1" >/dev/null; }    # to the main window
tray() { ui keygate post $WM_COMMAND "$1" >/dev/null; }
# keygate starts locked. The tray's Unlock takes the fake Hello's touches; the log of them starts anew, for what follows.
unlock_vault() {
    # The window exists a moment before the broker has said what the vault is; until then the tray has nothing to unlock.
    sleep 1
    tray 203
    sleep 1
    : >"$hello_dir/fake-hello.log"
}
click() { # click ID of the prompt, once it has stopped ignoring input
    prompt_ shown >/dev/null
    sleep 0.7
    post "$1"
}
pick() { # pick N: the Nth time in the open menu, with the keyboard
    ui '#32768' shown >/dev/null
    for ((i = 0; i < $1; i++)); do ui '#32768' post 256 40 >/dev/null; done
    ui '#32768' post 256 13 >/dev/null
    ui '#32768' gone >/dev/null
}
cancelled() { grep -c cancelled "$hello_dir/fake-hello.log" || true; }
shot() { prompt_ shot "$(winpath "$run/$1.bmp")" >/dev/null; }
mshot() { win_ shot "$(winpath "$run/$1.bmp")" >/dev/null; }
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

echo "== keys (throwaway, made now)"
for k in a b c; do ssh-keygen -q -t ed25519 -N '' -C "e2e-$k" -f "$work/key-$k" || exit 1; done
public_a=$(cut -d' ' -f2 "$work/key-a.pub")
public_b=$(cut -d' ' -f2 "$work/key-b.pub")
public_c=$(cut -d' ' -f2 "$work/key-c.pub")
ssh-keygen -q -t ed25519 -N '' -C host -f "$work/host" || exit 1
client hostline tower-test 20 >"$run/known_hosts"
client hostline tower-other 22 >>"$run/known_hosts"
sshd_port=
if python3 -I -c 'import paramiko' 2>/dev/null; then
    python3 -I scripts/e2e-sshd.py "$work/host" "$public_a" "$work/port" >"$work/sshd.out" 2>"$work/sshd.err" &
    sshd=$!
    for _ in $(seq 50); do [[ -s $work/port ]] && break; sleep 0.1; done
    sshd_port=$(cat "$work/port")
    echo "[127.0.0.1]:$sshd_port $(cut -d' ' -f1,2 "$work/host.pub")" >>"$run/known_hosts"
fi

echo "== import, list, policy"
import() { # import KEY ANSWER ARGS...: the confirm box is answered with 6 (yes) or 7 (no)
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
check "a host that was not confirmed is not imported" "$(import key-a 7 --comment e2e-a --host tower-test)" \
    "not confirmed"
hosts=(--host tower-test)
[[ $sshd_port ]] && hosts+=(--host "[127.0.0.1]:$sshd_port")
check "import a pinned key" "$(import key-a 6 --comment e2e-a "${hosts[@]}")" "imported SHA256:"
check "import a key with no server" "$(import key-b - --comment e2e-b)" "imported SHA256:"
check "import a third key, pinned elsewhere" "$(import key-c 6 --comment e2e-c --host tower-other)" \
    "imported SHA256:"
check "a second import is refused" "$(import key-b - --comment again)" "already there"
listed=$(keygate list)
check "list shows both" "$listed" "e2e-b"
check "list shows the server" "$listed" "server tower-test SHA256:"
check "policy changes a key" "$(keygate policy e2e-b --comment e2e-b2)" "changed"
check "policy took effect" "$(keygate list)" "e2e-b2"

echo "== the agent on $pipe"
(cd /mnt/c && timeout 210 "$win/keygate-fake.exe" run --pipe "$pipe" >"$work/agent.out" 2>&1) &
agent=$!
check "the agent's window exists" "$(ui keygate wait)" "found, visible=false"
unlock_vault
check "starting it again opens the window" "$(keygate run --pipe "$pipe")" "its window was opened"
check "which is really open" "$(win_ shown)" "shown"
sleep 0.7
mpost $ESC
win_ hidden >/dev/null
cp "$win/keygate-fake.exe" "$win/keygate-other.exe"
check "another program cannot share the pipe" "$(w "$win/keygate-other.exe" run --pipe "$pipe")" "is another agent running"
listed=$(SSH_AUTH_SOCK="\\\\.\\pipe\\$pipe" WSLENV=SSH_AUTH_SOCK w "$openssh/ssh-add.exe" -l)
check "ssh-add -l lists the keys" "$listed" "e2e-a (ED25519)"
check "ssh-add -l lists the second" "$listed" "e2e-b2 (ED25519)"

proof() { client proof "$1" "e2e session $1"; }
sign() { # sign NAME PUBLIC HOST-SEED LEAVE-MS [tag arguments...]
    local name=$1
    shift
    (cd /mnt/c && timeout 60 "$win/testclient.exe" sign "$pipe" "$@" >"$work/$name.out" 2>&1) &
    eval "pid_$name=$!"
}
result() { # result NAME: waits for that client and puts what it said in $out (not to be run in a subshell)
    eval "wait \$pid_$1"
    out=$(tr -d '\r' <"$work/$1.out")
}

echo "== once"
plan approve
try_once() {
    before=$(asked)
    early keygate-prompt $WM_COMMAND $ONCE
    sign once "$public_a" 20 0 -o "Tag=$(proof 1)"
    early_ms
}
undo_once() {
    sleep 0.7
    post $ESC
    result once
    prompt_ hidden >/dev/null
}
within try_once undo_once && check "a click in the first 500 ms is ignored" "$(asked)" "$before"
check "the prompt does not take the keyboard" "$(prompt_ front)" "front=false"
sleep 0.6
check "the window is in front of everything" "$(prompt_ top)" "topmost=true"
check "one request is shown large" "$(prompt_ enabled $ONCE)" "enabled=true"
check "with its words" "$(prompt_ text 1000)" "wants to log in to tower-test with the key e2e-a"
shot waiting-one
post $ONCE
result once
check "once signs" "$out" "signature verifies"
check "the window hides again" "$(prompt_ hidden)" "hidden"

# The throwaway server waits one minute for its login, so this comes early.
if [[ $sshd_port ]]; then
    echo "== the real ssh.exe against a server on 127.0.0.1"
    cp "$work/key-a.pub" "$run/key-a.pub"
    tag=$(proof 3)
    (
        cd /mnt/c && timeout 25 "$openssh/ssh.exe" -F NUL -o "IdentityAgent=//./pipe/$pipe" -o IdentitiesOnly=yes \
            -i "$(winpath "$run/key-a.pub")" -o "UserKnownHostsFile=$(winpath "$run/known_hosts")" -o GlobalKnownHostsFile=NUL \
            -o BatchMode=yes -o "Tag=$tag" -p "$sshd_port" git@127.0.0.1 echo "<hi & bye>" >"$work/ssh.out" 2>&1
    ) &
    ssh_pid=$!
    prompt_ rows 1 >/dev/null
    sleep 0.3
    shot waiting-ssh
    click $ONCE
    wait $ssh_pid
    check "ssh.exe logs in through keygate" "$(tr -d '\r' <"$work/ssh.out")" "hello from the test server"
    wait $sshd
    check "the server saw it" "$(cat "$work/sshd.out")" "authenticated"
    check "the log names the pinned server" "$(tr -d '\r' <"$run/log.txt" | tail -1)" "[127.0.0.1]:$sshd_port"
fi

echo "== window"
tag=$(proof 1)
sign first "$public_a" 20 0 "-oTag=$tag"
click $WINDOW
result first
check "window: first signature" "$out" "signature verifies"
before=$(asked)
sign second "$public_a" 20 0 -o "Tag $(proof 1)"
result second
check "window: the next is signed without a prompt" "$out" "signature verifies"
check "window: and without Hello" "$(asked)" "$before"
sign replay "$public_a" 20 0 -o "Tag=$tag"
click $DENY
result replay
check "a replayed proof does not use the window" "$out" "refused"
sign other "$public_a" 21 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
check "another server: a warning" "$(prompt_ text 1000)" "Not the server for this key"
check "and no time is offered" "$(prompt_ enabled $WINDOW)" "no control"
click $ESC
result other
check "another server is asked about, and Esc denies" "$out" "refused"
tray 201
sleep 0.3
sign ended "$public_a" 20 0 -o "Tag=$(proof 1)"
click $DENY
result ended
check "after End all it asks again" "$out" "refused"

echo "== interrupted while Hello is up"
plan hang
sign left "$public_a" 20 2500
click $ONCE
result left >/dev/null
sleep 0.5
check "disconnect cancels Hello" "$(hello_log)" "asked cancelled"
sign locked "$public_a" 20 0
click $ONCE
sleep 0.3
ui keygate post $WM_SESSION 7 >/dev/null
result locked
check "lock refuses" "$out" "refused"
ui keygate post $WM_SESSION 8 >/dev/null
sleep 0.5
check "lock cancelled Hello too" "$(cancelled)" "2"

echo "== two clients at once"
plan approve
sign left_key "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
sign right_key "$public_b" 21 0 -o "Tag=$(proof 2)"
check "two rows are visible at once" "$(prompt_ rows 2)" "2 rows"
check "a list has no button to allow one of them" "$(prompt_ enabled $ONCE)" "no control"
click $OPEN
sleep 0.7
check "a row opens large" "$(prompt_ rows 1)" "1 rows"
post $BACK
check "and there is a way back" "$(prompt_ rows 2)" "2 rows"
sleep 0.7
post $OPEN
sleep 0.7
post $ONCE
prompt_ rows 1 >/dev/null
sleep 0.7
post $ONCE
result left_key
check "two clients: the first" "$out" "signature verifies"
result right_key
check "two clients: the second" "$out" "signature verifies"
prompt_ hidden >/dev/null

echo "== approve ticked, two keys"
sign tick_a "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
sign tick_c "$public_c" 22 0 -o "Tag=$(proof 2)"
prompt_ rows 2 >/dev/null
sleep 0.7
check "both rows are counted" "$(prompt_ text $APPROVE_TICKED)" "Allow selected once (2)"
before=$(asked)
post $APPROVE_TICKED
result tick_a
check "approve ticked: the first key signs" "$out" "signature verifies"
result tick_c
check "approve ticked: the second key signs" "$out" "signature verifies"
check "with one Hello request per key" "$(($(asked) - before))" "2"
prompt_ hidden >/dev/null

echo "== an unknown session is not ticked"
sign plain "$public_a" 20 0
prompt_ rows 1 >/dev/null
sign known "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 2 >/dev/null
sleep 0.7
check "it starts unticked" "$(prompt_ text 1000)" "unticked | tower-test | e2e-a | An unknown program"
check "the other starts ticked" "$(prompt_ text 1010)" "ticked | tower-test | e2e-a | e2e session 1"
check "only one is counted" "$(prompt_ text $APPROVE_TICKED)" "Allow selected once (1)"
post $APPROVE_TICKED
result known
check "the ticked one signs" "$out" "signature verifies"
check "the unticked one still waits" "$(prompt_ rows 1)" "1 rows"
sleep 0.7
post $DENY
result plain
check "and was not approved" "$out" "refused"
prompt_ hidden >/dev/null

echo "== a row that arrives after a click"
plan "delay 1500"
before=$(asked)
sign first_row "$public_a" 20 0 -o "Tag=$(proof 1)"
click $ONCE
sign late "$public_c" 22 0 -o "Tag=$(proof 2)"
result first_row
check "the clicked row signs" "$out" "signature verifies"
check "the late row still waits" "$(prompt_ rows 1; prompt_ text 1000)" "e2e-c"
check "the earlier click asked once" "$(($(asked) - before))" "1"
sleep 0.7
post $DENY
result late
check "the late row was not covered by the click" "$out" "refused"
prompt_ hidden >/dev/null
plan approve

echo "== the X button"
try_x() {
    early keygate-prompt $WM_CLOSE 0
    sign x_one "$public_a" 20 0 -o "Tag=$(proof 1)"
    early_ms
}
undo_x() {
    sleep 0.7
    post $ESC
    result x_one
    prompt_ hidden >/dev/null
}
within try_x undo_x && check "X is ignored right after the window appears" "$(prompt_ rows 1; prompt_ shown)" "shown"
sign x_two "$public_c" 22 0 -o "Tag=$(proof 2)"
prompt_ rows 2 >/dev/null
sleep 0.7
before=$(asked)
prompt_ post $WM_CLOSE 0 >/dev/null
result x_one
check "X denies the first" "$out" "refused"
result x_two
check "X denies the second" "$out" "refused"
check "X hides the window" "$(prompt_ hidden)" "hidden"
check "X asks no Hello" "$(asked)" "$before"

echo "== three rows, and what Hello leaves possible"
sign three_a "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
sign three_c "$public_c" 22 0 -o "Tag=$(proof 2)"
prompt_ rows 2 >/dev/null
sign three_w "$public_a" 21 0 -o "Tag=$(proof 1)"
prompt_ rows 3 >/dev/null
sleep 0.7
shot waiting-dark
plan hang
before=$(cancelled)
post $APPROVE_TICKED
sleep 0.5
check "Hello up: no other approval" "$(prompt_ enabled $APPROVE_TICKED)" "enabled=false"
check "Hello up: not in front of its prompt" "$(prompt_ top)" "topmost=false"
shot waiting-hello
post 1025
sleep 0.7
check "Hello up: nor of the one it was not asked for" "$(prompt_ enabled 1021)" "enabled=false"
check "Hello up: deny works" "$(prompt_ enabled 1023)" "enabled=true"
shot waiting-hello-one
post $BACK
sleep 0.7
post $DENY_ALL
for name in three_a three_c three_w; do
    result $name
    check "deny all refuses $name" "$out" "refused"
done
check "deny all cancelled Hello" "$(($(cancelled) - before))" "1"
prompt_ hidden >/dev/null
plan approve

echo "== opened from the tray: open windows, history"
sign opens "$public_a" 20 0 -o "Tag=$(proof 1)"
click $WINDOW
result opens
tray 200
check "the tray opens the window" "$(win_ shown)" "shown"
check "not in front of everything" "$(win_ top)" "topmost=false"
mpost 312
sleep 0.3
listed=$(win_ text $LIST)
check "Allowed now lists it" "$listed" "e2e-a"
check "with server and time left" "$listed" "1 h left"
mshot windows
mpost 313
sleep 0.3
listed=$(win_ text $LIST)
check "History shows entries" "$listed" "Allowed once"
check "History shows refusals" "$listed" "Denied"
check "History shows the server" "$listed" "tower-test"
check_not "History has no command" "$listed" ".exe"
check_not "History has no command words" "$listed" "keygate-test"
mshot history
mpost 312
mpost $END_WINDOWS
sleep 0.3
check "End all empties Allowed now" "$(win_ text $LIST)" "None"
sign longer "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
shot row-times
click $MORE
ui '#32768' shot "$(winpath "$run/menu-times.bmp")" >/dev/null
pick 5
result longer
check "another time from the menu: signed" "$out" "signature verifies"
mpost 312
sleep 0.3
check "and the window lasts that long" "$(win_ text $LIST)" "20 h left"
mpost $END_WINDOWS
sleep 0.3
sign stays "$public_a" 21 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
sleep 0.7
post $DENY
result stays
sleep 0.3
check "opened by the user, it stays open" "$(win_ shown)" "shown"
check "and the prompt goes" "$(prompt_ hidden)" "hidden"
mpost $ESC
check "Esc hides it" "$(win_ hidden)" "hidden"

echo "== a request while the window is minimised"
sign min1 "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
prompt_ post $WM_SYSCOMMAND $SC_MINIMIZE >/dev/null
sleep 0.3
check "it can be minimised" "$(prompt_ inside $DENY)" "inside=false"
sign min2 "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 2 >/dev/null
sleep 0.3
check "a new request brings it back in full" "$(prompt_ inside $DENY_ALL)" "inside=true"
click $DENY_ALL
result min1
check "and Deny all works: the first" "$out" "refused"
result min2
check "and Deny all works: the second" "$out" "refused"
prompt_ hidden >/dev/null

echo "== About page and --version"
check "--version reports version" "$(keygate --version)" "keygate "
tray 207
win_ shown >/dev/null
sleep 0.5
check "About page shows version" "$(win_ text 400)" "Version "
check "Check for updates button is clickable" "$(win_ clickable 331)" "clickable=true"
check "Auto-check button is clickable" "$(win_ clickable 334)" "clickable=true"
check "Auto-check starts On" "$(win_ text 334)" "Auto-check: On"
mpost 334
sleep 0.3
check "Auto-check toggles Off" "$(win_ text 334)" "Auto-check: Off"
check "Auto-check persists to update-state.txt" "$(tr -d '\r' <"$run/update-state.txt")" "auto_check=false"
mpost 334
sleep 0.3
check "Auto-check toggles back On" "$(win_ text 334)" "Auto-check: On"
for btn in 335 336 337 338; do
    check "About link button $btn is clickable" "$(win_ clickable $btn)" "clickable=true"
done
mpost $ESC
win_ hidden >/dev/null

echo "== process"
ui memory
access=$(ui access)
check "other programs cannot read its memory" "$access" "read memory: denied"
check "or write it" "$access" "write memory: denied"
check "or read thread contexts" "$access" "thread get context: denied"
check "or write thread contexts" "$access" "thread set context: denied"
check "or suspend threads" "$access" "thread suspend: denied"

echo "== the normal build has no test stand-ins"
for marker in KEYGATE_TEST "keygate fake hello" fake-hello; do
    check "normal build lacks '$marker'" "$(grep -a -c "$marker" "$win/keygate.exe" || true)" "0"
    check_not "test build has '$marker'" "n$(grep -a -c "$marker" "$win/keygate-fake.exe" || true)" "n0"
done

echo "== quit while Hello is up"
plan hang
before=$(cancelled)
sign last "$public_a" 20 0
click $ONCE
sleep 0.3
ui keygate post $WM_COMMAND 202 >/dev/null
result last
check "quit refuses the client" "$out" "refused"
wait $agent
check "quit ends the program" "$?" "0"
check "quit cancelled Hello" "$(($(cancelled) - before))" "1"

log=$(tr -d '\r' <"$run/log.txt")
echo "== log"
echo "$log"
check_not "no proof in the log" "$log" "kg1."
check_not "no command line in the log" "$log" ".exe"
check "the agent reported no problem" "$(tr -d '\r' <"$work/agent.out")" "serving 3 key(s)"
check_not "every hardening measure applied" "$(cat "$work/agent.out")" "could not"

echo "== the light theme"
(cd /mnt/c && KEYGATE_TEST_LIGHT=1 KEYGATE_TEST_SECONDS=20 timeout 25 "$win/keygate-fake.exe" run --pipe "$pipe-l" \
    >"$work/light.out" 2>&1) &
light=$!
ui keygate wait >/dev/null
pipe_dark=$pipe
pipe=$pipe-l
unlock_vault
sign light_a "$public_a" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
sign light_c "$public_c" 22 0 -o "Tag=$(proof 2)"
prompt_ rows 2 >/dev/null
sign light_w "$public_a" 21 0 -o "Tag=$(proof 1)"
prompt_ rows 3 >/dev/null
sleep 0.7
shot waiting-light
post $DENY_ALL
for name in light_a light_c light_w; do result $name; done
pipe=$pipe_dark
tray 202
wait $light
check "the light run quits" "$?" "0"

# A run of its own, at 300 %: how many rows fit depends on the screen, and on a tall one the first and the last view
# together would show them all.
echo "== more rows than fit: the list scrolls, and what was not in view is not approved"
(cd /mnt/c && KEYGATE_TEST_DPI=288 KEYGATE_TEST_SECONDS=90 WSLENV="$WSLENV:KEYGATE_TEST_DPI" \
    timeout 95 "$win/keygate-fake.exe" run --pipe "$pipe-s" >"$work/scroll.out" 2>&1) &
scroller=$!
ui keygate wait >/dev/null
pipe_dark=$pipe
pipe=$pipe-s
plan approve
unlock_vault
many=16
for n in $(seq $many); do
    sign many$n "$public_a" 20 0 -o "Tag=$(proof 1)"
done
check "$many rows wait" "$(prompt_ rows $many)" "$many rows"
sleep 0.7
shot waiting-scroll
counted=$(prompt_ text $APPROVE_TICKED | tr -dc 0-9)
check "rows below the screen are not counted" "$((counted > 0 && counted < many / 2))" "1"
# The mouse wheel: the high word is the turn, 120 a notch, negative downwards.
wheel() { prompt_ post $WM_MOUSEWHEEL $(((65536 + $1 * 120) << 16)) >/dev/null; }
wheel -60
sleep 0.7
check "rows jumped over are not counted" "$(($(prompt_ text $APPROVE_TICKED | tr -dc 0-9) < many))" "1"
wheel 60
# A notch at a time: a step must not be taller than the list, or a row is never wholly in view.
for _ in $(seq 24); do
    wheel -1
    sleep 0.6
done
check "seen after scrolling through, all are counted" "$(prompt_ text $APPROVE_TICKED)" "Allow selected once ($many)"
shot waiting-scrolled
post $DENY_ALL
for n in $(seq $many); do result many$n; done
check "and denied together" "$out" "refused"
prompt_ hidden >/dev/null
pipe=$pipe_dark
tray 202
wait $scroller
check "the run at 300 % quits" "$?" "0"

echo "== the normal build, idle, on an empty store of its own"
mkdir -p "$run/localappdata"
(cd /mnt/c && LOCALAPPDATA=$(winpath "$run/localappdata") WSLENV=LOCALAPPDATA timeout 25 "$win/keygate.exe" run --pipe "$pipe-n" \
    >"$work/normal.out" 2>&1) &
normal=$!
client ui keygate.exe keygate wait
sleep 2
client ui keygate.exe memory
client ui keygate.exe access
client ui keygate.exe keygate post $WM_COMMAND 202
wait $normal
check "the normal build quits from its menu command" "$?" "0"
check "the normal build served the test pipe" "$(tr -d '\r' <"$work/normal.out")" "serving 0 key(s)"

echo "== keys: the Keys tab and its forms, on a store of their own"
run2=$run/keys
profile=$run2/profile
mkdir -p "$profile/Downloads"
printf 'unlocked' >"$run2/fake-screen.txt"
KEYGATE_TEST_DIR=$(winpath "$run2")
hello_dir=$run2
client hostline tower-test 20 >"$run2/known_hosts"
client hostline tower-other 22 >>"$run2/known_hosts"
keys_port=
if [[ $sshd_port ]]; then
    python3 -I scripts/e2e-sshd.py "$work/host" "@$work/new.pub" "$work/port2" >"$work/sshd2.out" 2>"$work/sshd2.err" &
    sshd2=$!
    for _ in $(seq 50); do [[ -s $work/port2 ]] && break; sleep 0.1; done
    keys_port=$(cat "$work/port2")
    echo "[127.0.0.1]:$keys_port $(cut -d' ' -f1,2 "$work/host.pub")" >>"$run2/known_hosts"
fi
# Enough servers for the form's list to scroll.
for n in 30 31 32 33; do client hostline "tower-$n" "$n" >>"$run2/known_hosts"; done
pipe=$pipe-k
agent_start() { # agent_start LIGHT OUTPUT: the profile folder is the test's, so no real file of the user is offered
    (cd /mnt/c && env ${1:+KEYGATE_TEST_LIGHT=1} USERPROFILE="$(winpath "$profile")" WSLENV="$WSLENV:USERPROFILE" \
        timeout 150 "$win/keygate-fake.exe" run --pipe "$pipe" >"$work/$2" 2>&1) &
    agent=$!
    ui keygate wait >/dev/null
    sleep 0.3
    unlock_vault
}
agent_list() { SSH_AUTH_SOCK="\\\\.\\pipe\\$pipe" WSLENV=SSH_AUTH_SOCK w "$openssh/ssh-add.exe" -l; }
form() { ui keygate-form "$@"; }
fpost() { form post $WM_COMMAND "$1" >/dev/null; }
act() { # act ID: a button of the form, once its page has stopped ignoring it
    sleep 0.7
    fpost "$1"
    sleep 0.4
}
open_form() { # open_form ID: from the Keys page
    mpost "$1"
    form shown >/dev/null
    sleep 0.3
}
keys_tab() {
    tray 200
    win_ shown >/dev/null
    mpost 314
    sleep 0.3
}
fshot() { form shot "$(winpath "$run/$1.bmp")" >/dev/null; }
exists() { [[ -e $1 ]] && echo there || echo absent; }

plan approve
agent_start "" keys.out
keys_tab
check "no keys: the first start" "$(win_ text $LIST)" "Add your first key"
mshot keys-empty

open_form 304
check "New key opens a form" "$(form text 620)" "New key"
check "it is not in front of everything" "$(form top)" "topmost=false"
mpost 305
sleep 0.3
check "a second form is not made" "$(form text 620)" "New key"
fshot form-new-empty
form set 601 "e2e new" >/dev/null
form space 700 >/dev/null
[[ $keys_port ]] && form space 702 >/dev/null
check "Space ticks a server" "$(form checked 700)" "checked=true"
check "the path waits for the backup tick" "$(form enabled 604)" "enabled=false"
form space 603 >/dev/null
check "the backup path is suggested from the name" "$(form text 604)" 'profile\Downloads\e2e new.key'
backup="$profile/Downloads/e2e new.key"
plan deny
act 606
check "Hello denied: the error shows" "$(form text 610)" "Windows Hello was cancelled."
check "Hello denied: the name stays" "$(form text 601)" "e2e new"
check "Hello denied: the tick stays" "$(form checked 700)" "checked=true"
check "Hello denied: no backup file" "$(exists "$backup")" "absent"
fshot form-new
plan approve
act 606
line=$(form text 609)
check "the result shows the public line" "$line" "ssh-ed25519 AAAA"
check "the backup file is there" "$(exists "$backup")" "there"
cp "$backup" "$work/backup.key" && chmod 600 "$work/backup.key"
check "the backup is that key" "$(ssh-keygen -y -f "$work/backup.key" | cut -d' ' -f2)" "$(cut -d' ' -f2 <<<"$line")"
check "the agent lists the new key at once" "$(agent_list)" "e2e new (ED25519)"
echo "$line" >"$work/new.pub"
fshot form-result-new
act 608
check "Delete the file says so" "$(form text 610)" "The file was deleted."
check "and the file is gone" "$(exists "$backup")" "absent"
fpost 2
check "Close ends the form" "$(form gone)" "gone"
listed=$(win_ text $LIST)
check "the Keys tab lists it with its server" "$listed" "e2e new | tower-test"
check "and its fingerprint" "$listed" "SHA256:"
mshot keys-one
mpost 3000
sleep 0.3
check "the copy button says Copied" "$(win_ text 3000)" "Copied"
check "the public line is on the clipboard" "$(client ui keygate-fake.exe clipboard "$line")" "same=true"

if [[ $keys_port ]]; then
    cp "$work/new.pub" "$run2/new.pub"
    (
        cd /mnt/c && timeout 25 "$openssh/ssh.exe" -F NUL -o "IdentityAgent=//./pipe/$pipe" -o IdentitiesOnly=yes \
            -i "$(winpath "$run2/new.pub")" -o "UserKnownHostsFile=$(winpath "$run2/known_hosts")" -o GlobalKnownHostsFile=NUL \
            -o BatchMode=yes -o "Tag=$(proof 4)" -p "$keys_port" git@127.0.0.1 true >"$work/ssh2.out" 2>&1
    ) &
    ssh_pid=$!
    prompt_ rows 1 >/dev/null
    click $ONCE
    wait $ssh_pid
    check "ssh.exe logs in with the new key" "$(tr -d '\r' <"$work/ssh2.out")" "hello from the test server"
    wait $sshd2
    mpost 314
    sleep 0.3
fi

open_form 3001
check "Edit shows the name" "$(form text 601)" "e2e new"
check "and its server ticked" "$(form checked 700)" "checked=true"
check "and not the others" "$(form checked 701)" "checked=false"
fshot form-edit
check "and the default time" "$(form text 612)" "1 hour"
fpost 612
pick 3
check "the menu changes the default time" "$(form text 612)" "4 hours"
form set 601 "e2e renamed" >/dev/null
act 606
check "Save closes the form" "$(form gone)" "gone"
check "the Keys tab shows the new default time" "$(win_ text $LIST)" "e2e renamed | tower-test, [127.0.0.1]:$keys_port · 4 hours"
check "the new name is listed" "$(win_ text $LIST)" "e2e renamed |"
check "and by the agent" "$(agent_list)" "e2e renamed"

echo "== keys: a request while the form is open, and Hello that does not answer"
mpost $ESC
win_ hidden >/dev/null
tray 200
win_ shown >/dev/null
mpost 314
open_form 304
form set 601 "typed by hand" >/dev/null
mpost $ESC
win_ hidden >/dev/null
plan hang
before=$(cancelled)
act 606
check "the form says it waits" "$(form text 610)" "Waiting for Windows Hello..."
check "no input while it waits" "$(form enabled 601)" "enabled=false"
check "nor a second job" "$(form enabled 606)" "enabled=false"
check "Cancel stays" "$(form enabled 2)" "enabled=true"
fshot form-waiting
new_public=$(cut -d' ' -f2 "$work/new.pub")
sign during "$new_public" 20 0 -o "Tag=$(proof 1)"
prompt_ rows 1 >/dev/null
check "a request brings up the prompt" "$(prompt_ shown)" "shown"
sleep 0.7
check "the typed name is still there" "$(form text 601)" "typed by hand"
check "job out: Once is disabled" "$(prompt_ enabled $ONCE)" "enabled=false"
check "job out: so is the time window" "$(prompt_ enabled $WINDOW)" "enabled=false"
check "job out: Deny works" "$(prompt_ enabled $DENY)" "enabled=true"
check "job out: not in front of Hello's prompt" "$(prompt_ top)" "topmost=false"
tray 200
win_ shown >/dev/null
mpost 314
sleep 0.3
check "job out: no new key job" "$(win_ enabled 304)" "enabled=false"
mpost $ESC
fpost 2
sleep 0.4
check "Cancel cancels Hello" "$(($(cancelled) - before))" "1"
check "the form stays and says so" "$(form text 610)" "Cancelled."
check "with the name" "$(form text 601)" "typed by hand"
check "then the prompt is in front again" "$(prompt_ top)" "topmost=true"
sleep 0.7
check "and can approve" "$(prompt_ enabled $ONCE)" "enabled=true"
post $DENY
result during
check "denied" "$out" "refused"
prompt_ hidden >/dev/null
fpost 2
check "a second Cancel closes the form" "$(form gone)" "gone"

echo "== keys: remove, restore, import"
plan approve
keys_tab
open_form 3002
check "Remove asks" "$(form text 620)" "e2e renamed"
fpost 2
form gone >/dev/null
try_remove() {
    before=$(asked)
    early keygate-form $WM_COMMAND 606
    mpost 3002
    early_ms
}
undo_remove() { # a late click may have removed it
    sleep 0.7
    if [[ $(agent_list) == *"e2e renamed"* ]]; then
        fpost 2
    else
        open_form 5000
        act 606
    fi
    form gone >/dev/null
}
within try_remove undo_remove && check "its button is deaf at first" "$(asked)" "$before"
fshot form-remove
act 606
check "Remove closes the form" "$(form gone)" "gone"
check_not "gone from the agent at once" "$(agent_list)" "e2e renamed"
check "the .removed file is there" "$(ls "$run2")" ".removed"
check "it is listed as removed" "$(win_ text $LIST)" "Recently removed | e2e renamed | Will be deleted on 2"
mshot keys-removed
open_form 5000
check "Restore asks" "$(form text 620)" "Restore"
fshot form-restore
act 606
check "Restore closes the form" "$(form gone)" "gone"
check "and the agent has it again" "$(agent_list)" "e2e renamed"

ssh-keygen -q -t ed25519 -N '' -C e2e-d -f "$work/key-d" || exit 1
cp "$work/key-d" "$profile/key d"
open_form 305
form space 605 >/dev/null
check "Browse opens a dialog of its own process" "$(ui '#32770' shown)" "shown"
sleep 0.5
check "the form waits for it" "$(form enabled 606)" "enabled=false"
ui '#32770' post $WM_COMMAND 2 >/dev/null
check "cancelling it closes it" "$(ui '#32770' gone)" "gone"
sleep 0.3
check "and frees the form" "$(form enabled 606)" "enabled=true"
form space 605 >/dev/null
ui '#32770' shown >/dev/null
sleep 0.5
fpost 2
check "closing the form closes the dialog" "$(ui '#32770' gone)" "gone"
form gone >/dev/null
open_form 305
form set 604 "\"$(winpath "$profile/key d")\"" >/dev/null
form set 601 "e2e imported" >/dev/null
fshot form-import
act 606
check "a pasted path is imported" "$(form text 609)" "$(cut -d' ' -f2 "$work/key-d.pub")"
check "the imported key is listed by the agent" "$(agent_list)" "e2e imported"
fshot form-result-import
fpost 2
form gone >/dev/null
check "the file it came from stays" "$(exists "$profile/key d")" "there"
mpost 313
sleep 0.3
listed=$(win_ text $LIST)
check "History shows the new key" "$listed" "Key created"
check "History shows the removal" "$listed" "Key removed"
tray 202
wait $agent
check "the keys run quits" "$?" "0"
check_not "and reported no problem" "$(cat "$work/keys.out")" "could not"

echo "== keys: the light theme"
agent_start light keys-light.out
keys_tab
open_form 3002
fshot form-light-remove
act 606
form gone >/dev/null
mshot keys-light
open_form 5000
fshot form-light-restore
fpost 2
form gone >/dev/null
open_form 3001
fshot form-light-edit
fpost 2
form gone >/dev/null
open_form 305
fshot form-light-import
fpost 2
form gone >/dev/null
open_form 304
form set 601 "light & dark" >/dev/null
form space 700 >/dev/null
form space 603 >/dev/null
fshot form-light-new
plan hang
act 606
fshot form-light-waiting
fpost 2
sleep 0.4
fshot form-light-error
plan approve
act 606
fshot form-light-result
fpost 2
form gone >/dev/null
# Three keys and more do not fit: the Keys tab scrolls.
win_ post $WM_MOUSEWHEEL $(((65536 - 60 * 120) << 16)) >/dev/null
sleep 0.3
mshot keys-scrolled
tray 202
wait $agent
check "the light keys run quits" "$?" "0"

mkdir -p .work/shots
for bmp in "$run"/waiting-*.bmp "$run"/windows.bmp "$run"/history.bmp "$run"/keys-*.bmp "$run"/form-*.bmp "$run"/*-times.bmp; do
    [[ -f $bmp ]] && cp "$bmp" "$work/" || continue
    png=.work/shots/$(basename "${bmp%.bmp}").png
    python3 -I -c 'import sys; from PIL import Image; Image.open(sys.argv[1]).convert("RGB").save(sys.argv[2])' \
        "$work/$(basename "$bmp")" "$png" 2>/dev/null || echo "note: no PNG (python3 PIL missing?): $bmp"
done

echo
echo "failures: $failures   test folder: $run"
exit $((failures > 0))

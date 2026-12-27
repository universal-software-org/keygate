#!/usr/bin/env bash
# End-to-end test of keygate-ssh: the wrapper, the real Windows ssh.exe, scp.exe and sftp.exe, and the built keygate.exe
# with the stand-in for Windows Hello, on a throwaway pipe, store and key, against a server on 127.0.0.1.
#
# It installs nothing, raises no Windows Hello prompt and contacts no other machine. keygate's window really opens and is
# clicked by the test client. Its Windows files go into a folder of their own, under a program name of their own, so that
# the clicks cannot reach another keygate's windows.
#
# usage: scripts/e2e-ssh-windows.sh   (needs ssh-keygen and python3 with paramiko)
set -u
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo" || exit 1
export RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
target=x86_64-pc-windows-gnu
openssh="/mnt/c/Program Files/OpenSSH"
user=$(cd /mnt/c && timeout 30 /mnt/c/Windows/System32/cmd.exe /c 'echo %USERNAME%' | tr -d '\r')
id=$RANDOM$RANDOM
pipe=keygate-test-ssh$id
win=/mnt/c/Users/$user/AppData/Local/Temp/keygate-build/ssh-e2e-$id
run=$win/run
# Short, for the sockets.
work=$repo/.work/w$$
rm -rf "$work"
mkdir -p "$work/r" "$work/bin" "$run" || exit 1
chmod 700 "$work" "$work/r"
[[ $(sha256sum "$win/../keygate.exe" 2>/dev/null) ]] && kept=$(sha256sum "$win/../keygate.exe")

timeout 300 cargo build -q -j6 --release -p keygate-ssh || exit 1
CARGO_TARGET_DIR=$repo/.work/target-fake timeout 300 cargo build -q -j6 --release --target $target -p keygate-win \
    --features fake-hello || exit 1
timeout 300 cargo build -q -j6 --release --target $target -p keygate-win --example testclient || exit 1
fake=keygate-ssh-e2e.exe
cp .work/target-fake/$target/release/keygate.exe "$win/$fake" || exit 1
cp "${CARGO_TARGET_DIR:-target}/$target/release/examples/testclient.exe" "$win/testclient.exe" || exit 1
for name in ssh.exe scp.exe sftp.exe; do ln -s "$repo/target/release/keygate-ssh" "$work/bin/$name"; done

failures=0
check() { # check "what" "text" "wanted substring"
    if [[ $2 == *"$3"* ]]; then
        echo "ok    $1"
    else
        echo "FAIL  $1: wanted '$3', got: $2"
        failures=$((failures + 1))
    fi
}
winpath() { wslpath -w "$1"; }
export KEYGATE_TEST_DIR KEYGATE_TEST_SECONDS=120
KEYGATE_TEST_DIR=$(winpath "$run")
export WSLENV=KEYGATE_TEST_DIR:KEYGATE_TEST_SECONDS
w() { (cd /mnt/c && timeout 20 "$@" 2>&1 | tr -d '\r'); }
ui() { w "$win/testclient.exe" ui "$fake" "$@"; }
asked() { grep -c asked "$run/fake-hello.log" 2>/dev/null || true; }
log_line() { tr -d '\r' <"$run/log.txt" | tail -1; }
WM_COMMAND=273
# The first waiting row's buttons; the ids are listed in scripts/e2e-windows.sh.
ONCE=1001 WINDOW=1002 DENY=1003
click() {
    ui keygate-prompt shown >/dev/null
    sleep 0.7
    ui keygate-prompt post $WM_COMMAND "$1" >/dev/null
}
shot() { ui keygate-prompt rows 1 >/dev/null; sleep 0.3; ui keygate-prompt shot "$(winpath "$run/$1.bmp")" >/dev/null; }

echo "== throwaway keys, server, store"
# The test build's screen, whatever the real one is.
printf unlocked >"$run/fake-screen.txt"
ssh-keygen -q -t ed25519 -N '' -C e2e -f "$work/key" || exit 1
ssh-keygen -q -t ed25519 -N '' -C host -f "$work/host" || exit 1
timeout 160 python3 -I scripts/e2e-ssh-sshd.py "$work/host" "$(cut -d' ' -f2 "$work/key.pub")" "$work/port" \
    >"$work/sshd.out" 2>"$work/sshd.err" &
sshd=$!
for _ in $(seq 100); do [[ -s $work/port ]] && break; sleep 0.1; done
port=$(cat "$work/port") || exit 1
echo "[127.0.0.1]:$port $(cut -d' ' -f1,2 "$work/host.pub")" >"$run/known_hosts"
cp "$work/key.pub" "$run/key.pub"
(cd /mnt/c && timeout 20 "$win/$fake" import --comment e2e --host "[127.0.0.1]:$port" <"$work/key" \
    >"$work/import.out" 2>&1) &
import=$!
sleep 0.3
ui '#32770' post $WM_COMMAND 6 >/dev/null
wait $import
check "import" "$(tr -d '\r' <"$work/import.out")" "imported SHA256:"
(cd /mnt/c && timeout 130 "$win/$fake" run --pipe "$pipe" >"$work/agent.out" 2>&1) &
agent=$!
check "the agent is up" "$(ui keygate wait)" "found"
printf approve >"$run/fake-hello.txt"
# keygate starts locked: the tray's Unlock.
sleep 1
ui keygate post 273 203 >/dev/null
sleep 1

# The options every program gets, as words for the session's shell.
options=(-F NUL -o IdentityAgent=//./pipe/$pipe -o IdentitiesOnly=yes -i "$(winpath "$run/key.pub")"
    -o "UserKnownHostsFile=$(winpath "$run/known_hosts")" -o GlobalKnownHostsFile=NUL -o BatchMode=yes)
quoted=$(printf '%q ' "${options[@]}")
ssh_line="timeout 30 $work/bin/ssh.exe $quoted -p $port git@127.0.0.1 echo hi"
scp_line="timeout 30 $work/bin/scp.exe $quoted -P $port git@127.0.0.1:nothing ."
sftp_line="timeout 30 $work/bin/sftp.exe $quoted -P $port -b NUL git@127.0.0.1"

# Sessions as in the unit tests: a stand-in `t3 serve`, under it a stand-in agent running a shell that obeys a pipe.
start() { # start NAME PROGRAM THREAD
    local dir=$work/$1
    mkdir -p "$dir"
    ln -s /usr/bin/bash "$dir/t3"
    ln -s /usr/bin/bash "$dir/$2"
    mkfifo "$dir/commands"
    printf 'exec 3<commands\nwhile IFS= read -r line <&3; do eval "$line"; done\n' >"$dir/shell"
    printf 'timeout 120 %s shell\n:\n' "$dir/$2" >"$dir/serve"
    (cd "$dir" && XDG_RUNTIME_DIR=$work/r T3CODE_THREAD_ID=$3 exec timeout 125 ./t3 serve >/dev/null 2>&1) &
    exec {fd}<>"$dir/commands"
    eval "fd_$1=$fd"
}
send() { # send SESSION NAME COMMAND-LINE
    local fd
    eval "fd=\$fd_$1"
    printf '%s\n' "{ $3 ; } >$work/$2.out 2>&1 </dev/null; echo \$? >$work/$2.status" >&"$fd"
}
result() { # result NAME: puts the output in $out
    for _ in $(seq 400); do [[ -s $work/$1.status ]] && break; sleep 0.1; done
    out="$(tr -d '\r' <"$work/$1.out") [status $(cat "$work/$1.status" 2>/dev/null)]"
}
start a claude mcp:aaaaaaaa-0000-4000-8000-000000000001
start b claude mcp:bbbbbbbb-0000-4000-8000-000000000002

echo "== two sessions, the real ssh.exe"
send a a1 "$ssh_line"
shot waiting-a
click $WINDOW
result a1
check "session A logs in" "$out" "hello from the test server"
log_a=$(log_line)
check "keygate names session A" "$log_a" "claude T3 aaaaaaaa ["
check "and A opened a window" "$log_a" "new window"
label_a=$(grep -o 'claude T3 aaaaaaaa \[[0-9a-f]*\]' <<<"$log_a")

before=$(asked)
send a a2 "$ssh_line"
result a2
check "A's next command needs no prompt" "$out" "hello from the test server"
check "by the open window" "$(log_line)" "$label_a"
check "and no Hello" "$(asked)" "$before"

send b b1 "$ssh_line"
shot waiting-b
click $DENY
result b1
check "A's window does not serve session B" "$out" "Permission denied"
check "keygate names session B" "$(log_line)" "claude T3 bbbbbbbb ["
send b b2 "$ssh_line"
click $ONCE
result b2
check "B logs in after its own approval" "$out" "hello from the test server"
label_b=$(grep -o '\[[0-9a-f]*\]' <<<"$(log_line)" | tail -1)
check "B has a key of its own" "$([[ $label_a == *"$label_b"* ]] && echo same || echo different)" "different"

echo "== scp.exe and sftp.exe use the same session"
# The test server has no file transfer, so only the login counts here.
before=$(asked)
send a a3 "$scp_line"
result a3
check "scp.exe logs in by A's window" "$(log_line)" "$label_a"
check "scp.exe got past the login" "$out" "subsystem request failed"
send a a4 "$sftp_line"
result a4
check "sftp.exe logs in by A's window" "$(log_line)" "$label_a"
check "neither asked Hello" "$(asked)" "$before"

echo "== no session: a job with neither an agent nor a terminal"
mkdir -p "$work/c"
ln -s /usr/bin/bash "$work/c/t3"
printf '%s >%s 2>&1 </dev/null\n:\n' "$ssh_line" "$work/c.out" >"$work/c/serve"
(cd "$work/c" && XDG_RUNTIME_DIR=$work/r exec timeout 60 ./t3 serve) &
bare=$!
shot waiting-none
click $ONCE
wait $bare
check "it can still be approved once" "$(tr -d '\r' <"$work/c.out")" "hello from the test server"
check "and keygate knows no session" "$(log_line)" "none"

echo "== log"
tr -d '\r' <"$run/log.txt"
for name in a b; do eval "echo exit >&\$fd_$name"; done
ui keygate post $WM_COMMAND 202 >/dev/null
wait $agent
kill $sshd 2>/dev/null
for _ in $(seq 50); do pgrep -f "helper $work/r" >/dev/null || break; sleep 0.1; done
check "the helpers left with their sessions" "n$(pgrep -cf "helper $work/r")" "n0"
[[ ${kept:-} ]] && check "keygate-build/keygate.exe is untouched" "$(sha256sum "$win/../keygate.exe")" "$kept"

echo
echo "failures: $failures   test folder: $run   work: $work"
exit $((failures > 0))

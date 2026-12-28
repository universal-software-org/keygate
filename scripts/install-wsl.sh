#!/usr/bin/env bash
# Installs or updates the WSL session wrapper (keygate-ssh) from GitHub Releases or a local folder,
# and symlinks ~/.local/bin/{ssh.exe,scp.exe,sftp.exe} to it.
#
# Usage:
#   install-wsl.sh                       # latest stable GitHub Release
#   install-wsl.sh --channel nightly     # latest nightly pre-release
#   install-wsl.sh --version v0.1.0      # specific release tag
#   install-wsl.sh --from-dir DIR        # local directory containing keygate-ssh (and optional SHA256SUMS.txt)
#   install-wsl.sh --uninstall           # restore OpenSSH symlinks and remove keygate-ssh
set -euo pipefail

REPO="${KEYGATE_REPO:-universal-software-org/keygate}"
CHANNEL="stable"
VERSION="latest"
FROM_DIR=""
UNINSTALL=0
BIN="${KEYGATE_BIN:-$HOME/.local/bin}"
LIB="${KEYGATE_LIB:-$HOME/.local/lib/keygate}"
PROGRAMS=(ssh.exe scp.exe sftp.exe)

while [ $# -gt 0 ]; do
    case "$1" in
        --channel) CHANNEL="${2:?missing channel}"; shift 2 ;;
        --version) VERSION="${2:?missing version}"; shift 2 ;;
        --from-dir) FROM_DIR="${2:?missing dir}"; shift 2 ;;
        --repo) REPO="${2:?missing repo}"; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

case "$CHANNEL" in
    stable|nightly) ;;
    *) echo "unknown channel: $CHANNEL (expected stable or nightly)" >&2; exit 2 ;;
esac

find_openssh() {
    for d in "/mnt/c/Program Files/OpenSSH" "/mnt/c/Windows/System32/OpenSSH"; do
        if [ -f "$d/ssh.exe" ]; then printf '%s' "$d"; return 0; fi
    done
    return 1
}

check_symlinks() {
    local p
    for p in "${PROGRAMS[@]}"; do
        if [ -e "$BIN/$p" ] && [ ! -L "$BIN/$p" ]; then
            echo "refusing to overwrite non-symlink $BIN/$p" >&2
            exit 1
        fi
    done
}

ensure_links() {
    mkdir -p "$BIN"
    local p
    for p in "${PROGRAMS[@]}"; do
        ln -sfn "$LIB/keygate-ssh" "$BIN/$p"
    done
}

if [ "$UNINSTALL" = 1 ]; then
    check_symlinks
    if openssh=$(find_openssh); then
        mkdir -p "$BIN"
        for p in "${PROGRAMS[@]}"; do ln -sfn "$openssh/$p" "$BIN/$p"; done
        echo "Restored OpenSSH symlinks in $BIN -> $openssh"
    else
        for p in "${PROGRAMS[@]}"; do [ -L "$BIN/$p" ] && rm -f "$BIN/$p"; done
        echo "Removed keygate-ssh symlinks in $BIN (OpenSSH folder not found)"
    fi
    rm -f "$LIB/keygate-ssh"
    exit 0
fi

check_symlinks
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

expected_hash=""
if [ -n "$FROM_DIR" ]; then
    if [ -f "$FROM_DIR/SHA256SUMS.txt" ]; then
        expected_hash=$(awk '$2 == "keygate-ssh" { print $1; exit }' "$FROM_DIR/SHA256SUMS.txt")
    fi
    if [ -n "$expected_hash" ] && [ -f "$LIB/keygate-ssh" ]; then
        current_hash=$(sha256sum "$LIB/keygate-ssh" | awk '{ print $1 }')
        if [ "$current_hash" = "$expected_hash" ]; then
            ensure_links
            echo "keygate-ssh is already up to date ($("$LIB/keygate-ssh" --version 2>/dev/null || echo "$current_hash"))."
            exit 0
        fi
    fi
    cp "$FROM_DIR/keygate-ssh" "$tmp/keygate-ssh"
    if [ -f "$FROM_DIR/SHA256SUMS.txt" ]; then
        (cd "$tmp" && grep ' keygate-ssh$' "$FROM_DIR/SHA256SUMS.txt" | sha256sum --check --quiet)
    fi
else
    if [ "$VERSION" != "latest" ]; then
        base="https://github.com/$REPO/releases/download/$VERSION"
    elif [ "$CHANNEL" = "nightly" ]; then
        base="https://github.com/$REPO/releases/download/nightly"
    else
        base="https://github.com/$REPO/releases/latest/download"
    fi
    curl -fsSL "$base/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
    expected_hash=$(awk '$2 == "keygate-ssh" { print $1; exit }' "$tmp/SHA256SUMS.txt")
    if [ -z "$expected_hash" ]; then
        echo "SHA256SUMS.txt does not list keygate-ssh" >&2
        exit 1
    fi
    if [ -f "$LIB/keygate-ssh" ]; then
        current_hash=$(sha256sum "$LIB/keygate-ssh" | awk '{ print $1 }')
        if [ "$current_hash" = "$expected_hash" ]; then
            ensure_links
            echo "keygate-ssh is already up to date ($("$LIB/keygate-ssh" --version 2>/dev/null || echo "$current_hash"))."
            exit 0
        fi
    fi
    echo "Downloading keygate-ssh ($CHANNEL/$VERSION) from $REPO ..."
    curl -fsSL "$base/keygate-ssh" -o "$tmp/keygate-ssh"
    (cd "$tmp" && grep ' keygate-ssh$' SHA256SUMS.txt | sha256sum --check --quiet)
fi

chmod 755 "$tmp/keygate-ssh"
mkdir -p "$LIB" "$BIN"
cp "$tmp/keygate-ssh" "$LIB/keygate-ssh.new"
mv "$LIB/keygate-ssh.new" "$LIB/keygate-ssh"
ensure_links

echo "Installed $LIB/keygate-ssh ($("$LIB/keygate-ssh" --version 2>/dev/null || echo "ok")) and linked ${PROGRAMS[*]} in $BIN."
case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo "Note: add $BIN to your PATH (before Windows OpenSSH) so ssh.exe/scp.exe/sftp.exe use keygate-ssh." ;;
esac

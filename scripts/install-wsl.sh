#!/usr/bin/env bash
# Installs or updates the WSL session wrapper (keygate-ssh) from GitHub Releases or a local folder,
# and symlinks ~/.local/bin/{ssh.exe,scp.exe,sftp.exe} to it.
#
# Usage:
#   install-wsl.sh                       # latest GitHub Release
#   install-wsl.sh --version v0.1.0      # specific release tag
#   install-wsl.sh --from-dir DIR        # local directory containing keygate-ssh (and optional SHA256SUMS.txt)
#   install-wsl.sh --uninstall           # restore OpenSSH symlinks and remove keygate-ssh
set -euo pipefail

REPO="${KEYGATE_REPO:-universal-software-org/keygate}"
VERSION="latest"
FROM_DIR=""
UNINSTALL=0
BIN="${KEYGATE_BIN:-$HOME/.local/bin}"
LIB="${KEYGATE_LIB:-$HOME/.local/lib/keygate}"
PROGRAMS=(ssh.exe scp.exe sftp.exe)

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:?missing version}"; shift 2 ;;
        --from-dir) FROM_DIR="${2:?missing dir}"; shift 2 ;;
        --repo) REPO="${2:?missing repo}"; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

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

if [ -n "$FROM_DIR" ]; then
    cp "$FROM_DIR/keygate-ssh" "$tmp/keygate-ssh"
    if [ -f "$FROM_DIR/SHA256SUMS.txt" ]; then
        (cd "$tmp" && grep ' keygate-ssh$' "$FROM_DIR/SHA256SUMS.txt" | sha256sum --check --quiet)
    fi
else
    if [ "$VERSION" = "latest" ]; then
        base="https://github.com/$REPO/releases/latest/download"
    else
        base="https://github.com/$REPO/releases/download/$VERSION"
    fi
    echo "Downloading keygate-ssh ($VERSION) from $REPO ..."
    curl -fsSL "$base/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
    curl -fsSL "$base/keygate-ssh" -o "$tmp/keygate-ssh"
    (cd "$tmp" && grep ' keygate-ssh$' SHA256SUMS.txt | sha256sum --check --quiet)
fi

chmod 755 "$tmp/keygate-ssh"
mkdir -p "$LIB" "$BIN"
cp "$tmp/keygate-ssh" "$LIB/keygate-ssh.new"
mv "$LIB/keygate-ssh.new" "$LIB/keygate-ssh"
for p in "${PROGRAMS[@]}"; do
    ln -sfn "$LIB/keygate-ssh" "$BIN/$p"
done

echo "Installed $LIB/keygate-ssh and linked ${PROGRAMS[*]} in $BIN."
case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo "Note: add $BIN to your PATH (before Windows OpenSSH) so ssh.exe/scp.exe/sftp.exe use keygate-ssh." ;;
esac

#!/usr/bin/env bash
# Makes the key that release builds are signed with, once. Android installs an update only if it is signed with the same
# key as what is installed, so this key must be kept (and backed up) and is never overwritten.
# usage: make-release-key.sh      (folder: $KEYGATE_ANDROID_KEYS, default ~/.config/keygate-android)
set -euo pipefail
dir=${KEYGATE_ANDROID_KEYS:-$HOME/.config/keygate-android}
keytool=${JAVA_HOME:-$HOME/Android/jdk}/bin/keytool
umask 077

if [ -f "$dir/release.p12" ] && [ -f "$dir/password" ]; then
    exit 0
fi
if [ -e "$dir/release.p12" ] || [ -e "$dir/password" ]; then
    echo "make-release-key: $dir holds only one of release.p12 and password; nothing was changed." >&2
    exit 1
fi
mkdir -p "$dir"
chmod 700 "$dir"
openssl rand -base64 32 >"$dir/password"
"$keytool" -genkeypair -keystore "$dir/release.p12" -storetype pkcs12 -storepass:file "$dir/password" \
    -alias keygate -keyalg RSA -keysize 4096 -validity 10000 -dname CN=keygate >/dev/null
chmod 600 "$dir/release.p12" "$dir/password"
echo "Made the release key in $dir. Back it up: without it no update can be installed."

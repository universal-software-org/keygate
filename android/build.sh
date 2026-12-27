#!/usr/bin/env bash
# Builds the Android app: the Rust library, the unit tests, lint, a debug APK and the signed release APK, then checks
# what is in them. The APKs are left in android/out.
# usage: build.sh [--google-services FILE]      (or KEYGATE_GOOGLE_SERVICES; without it, push is not set up)
set -euo pipefail
here=$(dirname "$(readlink -f "$0")")
root=$(dirname "$here")

services=${KEYGATE_GOOGLE_SERVICES:-}
if [ "${1:-}" = --google-services ]; then services=$2; shift 2; fi
[ $# -eq 0 ] || { echo "usage: build.sh [--google-services FILE]" >&2; exit 2; }
[ -z "$services" ] || services=$(realpath -e "$services")
export KEYGATE_GOOGLE_SERVICES=$services

export ANDROID_HOME=${ANDROID_HOME:-$HOME/Android/Sdk}
export JAVA_HOME=${JAVA_HOME:-$HOME/Android/jdk}
# apksigner looks for java here only.
export PATH=$JAVA_HOME/bin:$PATH
export GRADLE_USER_HOME=${GRADLE_USER_HOME:-$root/.work/gradle-home}
export ANDROID_USER_HOME=${ANDROID_USER_HOME:-$root/.work/android-home}
mkdir -p "$GRADLE_USER_HOME" "$ANDROID_USER_HOME"

# The wrapper is the one that Gradle published for this version.
echo "621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8  $here/gradle/wrapper/gradle-wrapper.jar" |
    sha256sum --check --quiet

# --- The Rust library ---
ndk=$ANDROID_HOME/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$ndk/aarch64-linux-android33-clang
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=$ndk/x86_64-linux-android33-clang
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4} RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
# Panic messages name source files: not this PC's paths.
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$root=/keygate"
export CARGO_TARGET_DIR=$here/build/cargo
(cd "$root" && nice cargo build --locked --profile app -p keygate-app \
    --target aarch64-linux-android --target x86_64-linux-android)
# And for this PC, so that the JVM tests run the real library.
(cd "$root" && nice cargo build --locked --profile app -p keygate-app)
rm -rf "$here/build/rust"
for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
    mkdir -p "$here/build/rust/jniLibs/${pair#*:}"
    cp "$CARGO_TARGET_DIR/${pair%:*}/app/libkeygate_app.so" "$here/build/rust/jniLibs/${pair#*:}/"
done
mkdir -p "$here/build/rust/host"
cp "$CARGO_TARGET_DIR/app/libkeygate_app.so" "$here/build/rust/host/"

# --- The app ---
"$here/make-release-key.sh"
(cd "$here" && nice ./gradlew --no-daemon --console=plain --max-workers=4 \
    testDebugUnitTest lintDebug lintRelease assembleDebug assembleRelease)

rm -rf "$here/out"
mkdir -p "$here/out"
cp "$here/app/build/outputs/apk/release/app-release.apk" "$here/out/keygate.apk"
cp "$here/app/build/outputs/apk/debug/app-debug.apk" "$here/out/keygate-debug.apk"

# --- What is in them ---
fail() { echo "build.sh: $*" >&2; exit 1; }
tools=$ANDROID_HOME/build-tools/36.0.0
for apk in "$here/out/keygate.apk" "$here/out/keygate-debug.apk"; do
    unpacked=$(mktemp -d)
    unzip -qq "$apk" -d "$unpacked"
    "$tools/aapt2" dump xmltree --file AndroidManifest.xml "$apk" >"$unpacked/manifest.txt"
    ! grep -rqaF -e "$HOME" -e "$root" "$unpacked" || fail "$apk holds paths of this PC"
    if [ -z "$services" ]; then
        # The shapes of a Google API key and of a Firebase app id.
        ! grep -rqaE -e 'AIza[0-9A-Za-z_-]{35}' -e '1:[0-9]{6,}:android:[0-9a-f]{8,}' "$unpacked" ||
            fail "$apk holds google-services values though it was built without them"
    fi
    if [ "$apk" = "$here/out/keygate.apk" ]; then
        ! grep -rqaE 'DebugActivity|DebugPush|KeyCheck' "$unpacked" || fail "the release build has the debug entries"
        ! grep -q 'android:debuggable.*=true' "$unpacked/manifest.txt" || fail "the release build is debuggable"
    fi
    rm -rf "$unpacked"
done

[ -n "$services" ] && echo "Built with push." || echo "Built WITHOUT push."
for apk in "$here/out/keygate.apk" "$here/out/keygate-debug.apk"; do
    echo "$apk"
    echo "  SHA-256          $(sha256sum "$apk" | cut -d' ' -f1)"
    "$tools/apksigner" verify --print-certs "$apk" | sed -n 's/.*certificate SHA-256 digest: /  signed by (cert) /p'
done

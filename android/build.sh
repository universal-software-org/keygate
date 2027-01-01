#!/usr/bin/env bash
# Builds the Android app: the Rust library, the unit tests, lint, a debug APK, the signed release APK, and optionally
# a signed Play Store AAB, then checks what is in them. Outputs are left in android/out.
# usage: build.sh [--google-services FILE] [--bundle] [--upload-keys DIR]
set -euo pipefail
here=$(dirname "$(readlink -f "$0")")
root=$(dirname "$here")

services=${KEYGATE_GOOGLE_SERVICES:-}
bundle=${KEYGATE_BUILD_BUNDLE:-0}
upload_keys=${KEYGATE_PLAY_UPLOAD_KEYS:-}
while [ $# -gt 0 ]; do
    case "$1" in
        --google-services) services=$2; shift 2 ;;
        --bundle) bundle=1; shift ;;
        --upload-keys) upload_keys=$2; bundle=1; shift 2 ;;
        *) echo "usage: build.sh [--google-services FILE] [--bundle] [--upload-keys DIR]" >&2; exit 2 ;;
    esac
done
[ -z "$services" ] || services=$(realpath -e "$services")
[ -z "$upload_keys" ] || upload_keys=$(realpath -e "$upload_keys")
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
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$ndk/aarch64-linux-android35-clang
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=$ndk/x86_64-linux-android35-clang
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

# --- The app (APK) ---
"$here/make-release-key.sh"
(cd "$here" && nice ./gradlew --no-daemon --console=plain --max-workers=4 \
    testDebugUnitTest lintDebug lintRelease assembleDebug assembleRelease)

rm -rf "$here/out"
mkdir -p "$here/out"
cp "$here/app/build/outputs/apk/release/app-release.apk" "$here/out/keygate.apk"
cp "$here/app/build/outputs/apk/debug/app-debug.apk" "$here/out/keygate-debug.apk"

# --- Optional Play Store AAB (signed with upload key when provided) ---
if [ "$bundle" = "1" ]; then
    aab_keys=${upload_keys:-${KEYGATE_ANDROID_KEYS:-$HOME/.config/keygate-android}}
    [ -f "$aab_keys/release.p12" ] && [ -f "$aab_keys/password" ] || {
        echo "build.sh: upload keystore not found in $aab_keys" >&2
        exit 1
    }
    (cd "$here" && KEYGATE_ANDROID_KEYS="$aab_keys" nice ./gradlew --no-daemon --console=plain --max-workers=4 \
        bundleRelease)
    cp "$here/app/build/outputs/bundle/release/app-release.aab" "$here/out/keygate.aab"
fi

# --- What is in them ---
fail() { echo "build.sh: $*" >&2; exit 1; }
tools=$ANDROID_HOME/build-tools/36.0.0

check_archive() {
    local artifact=$1 is_release=$2 is_aab=$3
    local unpacked
    unpacked=$(mktemp -d)
    unzip -qq "$artifact" -d "$unpacked"
    ! grep -rqaF -e "$HOME" -e "$root" "$unpacked" || fail "$artifact holds paths of this PC"
    if [ -z "$services" ]; then
        # The shapes of a Google API key and of a Firebase app id.
        ! grep -rqaE -e 'AIza[0-9A-Za-z_-]{35}' -e '1:[0-9]{6,}:android:[0-9a-f]{8,}' "$unpacked" ||
            fail "$artifact holds google-services values though it was built without them"
    else
        grep -rqaE '1:[0-9]{6,}:android:[0-9a-f]{8,}' "$unpacked" ||
            fail "$artifact is missing Firebase app id though --google-services was passed"
    fi
    if [ "$is_release" = "1" ]; then
        ! grep -rqaE 'DebugActivity|DebugPush|KeyCheck' "$unpacked" || fail "$artifact has debug entries"
        if [ "$is_aab" = "0" ]; then
            "$tools/aapt2" dump xmltree --file AndroidManifest.xml "$artifact" >"$unpacked/manifest.txt"
            ! grep -q 'android:debuggable.*=true' "$unpacked/manifest.txt" || fail "$artifact is debuggable"
        else
            ! grep -rqa 'debuggable' "$unpacked/base/manifest/AndroidManifest.xml" ||
                fail "$artifact manifest mentions debuggable"
        fi
    fi
    rm -rf "$unpacked"
}

check_archive "$here/out/keygate.apk" 1 0
check_archive "$here/out/keygate-debug.apk" 0 0
if [ -f "$here/out/keygate.aab" ]; then
    check_archive "$here/out/keygate.aab" 1 1
fi

[ -n "$services" ] && echo "Built with push." || echo "Built WITHOUT push."
for apk in "$here/out/keygate.apk" "$here/out/keygate-debug.apk"; do
    echo "$apk"
    echo "  SHA-256          $(sha256sum "$apk" | cut -d' ' -f1)"
    cert=$("$tools/apksigner" verify --print-certs "$apk" | sed -n 's/.*certificate SHA-256 digest: //p' | head -n1)
    echo "  signed by (cert) $cert"
    if [ "$apk" = "$here/out/keygate.apk" ] && [ -n "${KEYGATE_EXPECT_APK_CERT_SHA256:-}" ]; then
        [ "${cert,,}" = "${KEYGATE_EXPECT_APK_CERT_SHA256,,}" ] ||
            fail "APK cert $cert does not match expected $KEYGATE_EXPECT_APK_CERT_SHA256"
    fi
done

if [ -f "$here/out/keygate.aab" ]; then
    echo "$here/out/keygate.aab"
    echo "  SHA-256          $(sha256sum "$here/out/keygate.aab" | cut -d' ' -f1)"
    aab_cert=$("$JAVA_HOME/bin/keytool" -printcert -jarfile "$here/out/keygate.aab" |
        sed -n 's/.*SHA256:[[:space:]]*//p' | head -n1 | tr -d ':' | tr 'A-F' 'a-f')
    echo "  signed by (cert) $aab_cert"
    if [ -n "${KEYGATE_EXPECT_AAB_CERT_SHA256:-}" ]; then
        [ "$aab_cert" = "${KEYGATE_EXPECT_AAB_CERT_SHA256,,}" ] ||
            fail "AAB cert $aab_cert does not match expected $KEYGATE_EXPECT_AAB_CERT_SHA256"
    fi
fi

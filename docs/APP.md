# The Android app

`org.universalsoftware.keygate`, in `android/`. Kotlin for the screens and the phone's own services; everything it shares with
the PC is Rust (`crates/keygate-app`, which uses `keygate-core` and `keygate-wire`). Design: `PHONE.md`; protocol:
`BRIDGE.md`; what a fingerprint signs: `APPROVAL.md`.

## Build

Needs the Android SDK (`$ANDROID_HOME`, default `~/Android/Sdk`) with `platforms;android-37.0`, `build-tools;36.0.0` and
`ndk;28.2.13676358`, a JDK (`$JAVA_HOME`, default `~/Android/jdk`) and the Rust targets `aarch64-linux-android` and
`x86_64-linux-android`.

```sh
android/build.sh                                       # without push
android/build.sh --google-services FILE                # with push; or KEYGATE_GOOGLE_SERVICES=FILE
```

It builds the Rust library, runs the JVM tests and lint, builds both APKs into `android/out/`, checks what is in them
(no paths of this PC, no google-services values unless asked, no debug entries in the release) and prints the SHA-256 of
each APK and of its signing certificate.

The four values Firebase needs are read from the named file at build time. The file is never copied into the repository.
An APK built with them holds them, as every Android app with push does.

## Signing

`build.sh` runs `make-release-key.sh`, which makes the release key once in `~/.config/keygate-android/` (or
`$KEYGATE_ANDROID_KEYS`): `release.p12` and `password`, readable by this user only. It is never overwritten. **Back it
up**: Android installs an update only over an app signed with the same key. Without it the app must be removed and paired
again. Debug builds use Android's throwaway debug key and the id `org.universalsoftware.keygate.debug`, so both can be
installed side by side.

## Install and pair

```sh
adb install android/out/keygate.apk
```

In keygate on the PC press "Pair a phone", then "Pair with your PC" in the app, and compare the two codes before
confirming on the PC. The app then shows keygate's list of keys and servers; a fingerprint takes it.

## What the app checks

The checks are in `crates/keygate-app/src/check.rs`. One object holds what the screen shows and builds the bytes the
fingerprint signs, so they cannot differ.

- The data is an SSH login with a key of the list, not forwarded, and the server proved its host key (`session-bind`).
  Otherwise the request is "not shown as valid" and can only be denied.
- A server is named from the app's own list only. Any other is "Unknown server", with its key's fingerprint, Once only.
- A time window is offered only if the PC offers one and the server's session proof checks out.
- A choice that was not offered is not signed, nor is anything after the request's time has run out.
- The signature is verified against the approval key before it is sent.
- "Signed" is said only after the PC says so, and "denied" never: when the PC no longer has a request, the app says only
  that.
- A request that ends while it is on screen closes at once, also while the fingerprint is asked for: the prompt goes, and
  nothing is sent.
- A changed list of keys and servers is shown as a difference and takes a fingerprint; until then the old one is used.
  Its button counts only once the end of the list has been on the screen.
  The button takes exactly the list whose lines are on screen: if the PC sends another one meanwhile, nothing is taken and
  it has to be opened again.
- The PC's certificate must be exactly the one of the QR code (TLS 1.3 only).

A button counts only once the screen has been unchanged, in front and uncovered for 500 ms.

## The screens

Each screen is a text that scrolls above buttons that stay at the bottom; held sideways, the buttons are at the right of
the text. Colours follow the system's light or dark (`res/values*/colors.xml`, measured by `ContrastTest`). What a screen
says and which buttons it has is decided in the shared Rust model (`crates/keygate-app/src/{model,look,texts,notices}.rs`),
not in the views; `android/.../model/` is a thin Kotlin effect runner over JNI.

- A request reads as a sentence: the session "wants to log in to" the server "with the key" the key, then the command as
  the program reports it. The coloured button is the key's time ("Allow for 4 hours"), with "Allow once", "Other times"
  and "Deny". Without a time, "Allow once" is coloured. For a shared key the line under the buttons says that a time covers
  every session on the PC; the approval signs that the key is shared.
- For a server that is unknown, or is on the list but not for this key, a red box says so, no time is offered and "Deny"
  is the coloured button. The app tells the two apart by looking for the proven fingerprint in its own list.
- Session, command, server and key are shown as one line each, without characters that reorder or hide, and a long
  session name is cut, keeping the session's key at its end. Line breaks in a command are shown as "⏎".
- After an answer the screen says what is known under its own heading; "Signed" only once the PC has said so.
- Home: what waits, the last refusal, until when the PC is unlocked, and "Refresh" and "Unpair".

The buttons count 500 ms after they appear or move, also when the phone is turned.

## What a locked vault looks like

- A request waits at the PC for the unlock: "Unlock Keygate on the PC" and "A request waits there. It cannot be allowed
  until Keygate is unlocked with Windows Hello.", on the home screen and as a notification with that title and nothing else,
  also on the lock screen. After the unlock the request is asked with its details, and the notification becomes that one.
- A request refused because the vault and the screen were locked, or because the unlocked vault lacks the key, is said as
  the last refusal.

## What is stored on the phone

| What | Where | Protection |
|---|---|---|
| Approval key, P-256 | Android Keystore: StrongBox, else the trusted environment | Not exportable. One strong biometric per signature, unlocked phone, gone after a new fingerprint is enrolled |
| Connection key, P-256 | Android Keystore | Not exportable. No fingerprint, so that a push can be followed up while locked. It can fetch and deny, not approve |
| Pairing: id, PC address and port, certificate fingerprint, approval public key, list of keys and servers | The app's private preferences | No secret. In no backup or device transfer |
| Firebase's installation id and token | Firebase's files in the app | Removed with the pairing |

Requests are held in memory only. Nothing about them is logged. "Unpair" deletes the keys and the rest; it
does not tell the PC, where the phone has to be removed as well.

## Push

FCM only says "look". The app then fetches the request itself over Tailscale and shows a notification: "A request is
waiting", and names server and key ("Login to github.com?") only if the screen is not locked. If the fetch fails: "Something is waiting on your PC". The
notification has no approve button and goes when its time is over. A push of normal priority says that something ended: it
changes or removes a notification that is up, makes no sound, never brings one back, and a failed fetch changes nothing.
Automatic start and data collection of Firebase are off; it starts only in a paired app. The PC gets the push address when
pairing, when Google changes it and, in case one of those did not arrive, when the app is opened for the first time after
it was started.

A phone with the app from before the unlock notice keeps working with this bridge and needs no new pairing. It ignores
the wait for the unlock and shows nothing for it, its home screen still says that requests are refused while the vault is
locked, and it still says "Denied" or "Refused" for a request that the PC withdrew.

## Tests

```sh
cargo test -p keygate-app                              # the Rust border
android/build.sh                                       # includes the JVM tests and lint
bash scripts/mutate-app.sh                             # deliberate bugs in both, each must be caught
```

`crates/keygate-bridge/tests/apppc.rs` runs the real broker and bridge with a stand-in for Hello, for tests on an emulator:

```sh
KEYGATE_APP_PC=FOLDER:PORT cargo test -p keygate-bridge --test apppc -- --ignored --nocapture
```

It puts `10.0.2.2`, the emulator's name for its host, into the QR code. Give the app that code as it is: the pairing code
covers the address. Do not bring the emulator to it with `adb reverse`, which also hides airplane mode.

Debug builds have three extra ways in for `adb`, which release builds do not:

```sh
P=org.universalsoftware.keygate.debug; K=$P/org.universalsoftware.keygate
adb shell am start -n $K.DebugActivity --es qr64 BASE64     # a QR code's text, on the scan screen
adb shell am broadcast -n $K.DebugPush                      # what a push does
adb shell am broadcast -n $K.KeyCheck                       # unpaired app: what Android says about the two keys
```

`KeyCheck` is how the Keystore settings are tested, which the JVM tests cannot do. After a change to `DeviceKeys.kt` run it
on a device: every value must be `true` except `approval.signsWithoutFinger`. The camera, `FLAG_SECURE`, the hiding of
overlays, the notification's visibility and how the screens look, TalkBack included, are also only checked on a device.

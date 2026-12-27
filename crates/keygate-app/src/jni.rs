//! The border to Kotlin (`org.universalsoftware.keygate.Core`). Each function converts its arguments, calls the Rust that
//! does the work and converts the result. A refusal becomes an `IllegalArgumentException` with the reason; a panic is
//! caught by `with_env` and becomes a `RuntimeException`, so none unwinds into Java. The app is built with
//! `panic = "unwind"` for this (profile `app`).

use jni::errors::{Error, ThrowRuntimeExAndDefault};
use jni::objects::{JByteArray, JClass, JString};
use jni::strings::JNIString;
use jni::sys::{jint, jlong};
use jni::{Env, EnvUnowned, jni_str};

use crate::check::{self, Clock, Phone};
use crate::{Refusal, json, list, net, pairing};

type Jni<T> = Result<T, Error>;

fn refuse<T: Default>(env: &mut Env, why: Refusal) -> Jni<T> {
    env.throw_new(jni_str!("java/lang/IllegalArgumentException"), JNIString::from(why))?;
    Ok(T::default())
}

fn blob<'a>(env: &mut Env<'a>, result: Result<Vec<u8>, Refusal>) -> Jni<JByteArray<'a>> {
    match result {
        Ok(bytes) => env.byte_array_from_slice(&bytes),
        Err(why) => refuse(env, why),
    }
}

fn text<'a>(env: &mut Env<'a>, result: Result<String, Refusal>) -> Jni<JString<'a>> {
    match result {
        Ok(text) => env.new_string(text),
        Err(why) => refuse(env, why),
    }
}

fn take(env: &Env, array: &JByteArray) -> Jni<Vec<u8>> {
    env.convert_byte_array(array)
}

fn string(env: &Env, value: &JString) -> Jni<String> {
    value.try_to_string(env)
}

/// An exported function: `$name` is its Kotlin name after `Core_`.
macro_rules! export {
    ($name:ident($env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block) => {
        #[unsafe(no_mangle)]
        pub extern "system" fn $name<'a>(mut unowned: EnvUnowned<'a>, _class: JClass<'a> $(, $arg: $ty)*) -> $ret {
            unowned.with_env(|$env| -> Jni<$ret> { $body }).resolve::<ThrowRuntimeExAndDefault>()
        }
    };
}

export!(Java_org_universalsoftware_keygate_Core_qr(env, qr: JString<'a>) -> JString<'a> {
    let qr = string(env, &qr)?;
    text(env, pairing::parse(&qr).map(|i| json::invite(&i).to_string()))
});

export!(Java_org_universalsoftware_keygate_Core_pairingCode(
    env, qr: JString<'a>, approval: JByteArray<'a>, connection: JByteArray<'a>, name: JString<'a>) -> JString<'a> {
    let (qr, name) = (string(env, &qr)?, string(env, &name)?);
    let (approval, connection) = (take(env, &approval)?, take(env, &connection)?);
    text(env, pairing::code(&qr, &approval, &connection, &name))
});

export!(Java_org_universalsoftware_keygate_Core_pairMessage(
    env, qr: JString<'a>, approval: JByteArray<'a>, connection: JByteArray<'a>, name: JString<'a>) -> JByteArray<'a> {
    let (qr, name) = (string(env, &qr)?, string(env, &name)?);
    let (approval, connection) = (take(env, &approval)?, take(env, &connection)?);
    blob(env, pairing::message(&qr, &approval, &connection, &name))
});

export!(Java_org_universalsoftware_keygate_Core_connectBytes(
    env, challenge: JByteArray<'a>, pairing_id: JByteArray<'a>, fingerprint: JByteArray<'a>) -> JByteArray<'a> {
    let (challenge, id, fingerprint) = (take(env, &challenge)?, take(env, &pairing_id)?, take(env, &fingerprint)?);
    blob(env, net::connect_bytes(&challenge, &id, &fingerprint))
});

export!(Java_org_universalsoftware_keygate_Core_pairStatusBytes(
    env, challenge: JByteArray<'a>, fingerprint: JByteArray<'a>) -> JByteArray<'a> {
    let (challenge, fingerprint) = (take(env, &challenge)?, take(env, &fingerprint)?);
    blob(env, net::pair_status_bytes(&challenge, &fingerprint))
});

export!(Java_org_universalsoftware_keygate_Core_auth(env, signature: JByteArray<'a>) -> JByteArray<'a> {
    let signature = take(env, &signature)?;
    blob(env, net::auth(&signature))
});

export!(Java_org_universalsoftware_keygate_Core_pairStatus(env, signature: JByteArray<'a>) -> JByteArray<'a> {
    let signature = take(env, &signature)?;
    blob(env, net::pair_status(&signature))
});

export!(Java_org_universalsoftware_keygate_Core_list(env) -> JByteArray<'a> {
    blob(env, net::list())
});

export!(Java_org_universalsoftware_keygate_Core_deny(env, id: JByteArray<'a>) -> JByteArray<'a> {
    let id = take(env, &id)?;
    blob(env, net::deny(&id))
});

export!(Java_org_universalsoftware_keygate_Core_pushToken(env, token: JString<'a>) -> JByteArray<'a> {
    let token = string(env, &token)?;
    blob(env, net::push_token(&token))
});

export!(Java_org_universalsoftware_keygate_Core_reply(env, payload: JByteArray<'a>) -> JString<'a> {
    let payload = take(env, &payload)?;
    text(env, net::reply(&payload).map(|r| json::reply(&r).to_string()))
});

export!(Java_org_universalsoftware_keygate_Core_state(
    env, payload: JByteArray<'a>, known: JString<'a>, pairing_id: JByteArray<'a>, approval: JByteArray<'a>,
    wall: jlong, now_ms: jlong) -> JString<'a> {
    let payload = take(env, &payload)?;
    let known = string(env, &known)?;
    let (id, approval) = (take(env, &pairing_id)?, take(env, &approval)?);
    let Ok(pairing) = id.try_into() else { return refuse(env, net::UNREADABLE) };
    let clock = Clock { wall: u64::try_from(wall).unwrap_or(0), now_ms: u64::try_from(now_ms).unwrap_or(0) };
    let state = check::state(&payload, &known, &Phone { pairing, approval }, clock);
    text(env, state.map(|s| json::state(&s).to_string()))
});

export!(Java_org_universalsoftware_keygate_Core_signedBytes(env, handle: jlong, choice: jint, now_ms: jlong)
    -> JByteArray<'a> {
    let (choice, now) = (u32::try_from(choice).unwrap_or(u32::MAX), u64::try_from(now_ms).unwrap_or(u64::MAX));
    blob(env, check::signed_bytes(handle, choice, now))
});

export!(Java_org_universalsoftware_keygate_Core_approve(env, handle: jlong, choice: jint, signature: JByteArray<'a>)
    -> JByteArray<'a> {
    let signature = take(env, &signature)?;
    blob(env, check::approve(handle, u32::try_from(choice).unwrap_or(u32::MAX), &signature))
});

export!(Java_org_universalsoftware_keygate_Core_describe(env, known: JString<'a>) -> JString<'a> {
    let known = string(env, &known)?;
    text(env, list::parse(&known).map(|keys| serde_json::json!(list::describe(&keys)).to_string()))
});

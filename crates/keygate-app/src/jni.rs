//! The border to Kotlin (`org.universalsoftware.keygate.Core`). Each function converts its arguments, calls the Rust that
//! does the work and converts the result. A refusal becomes an `IllegalArgumentException` with the reason; a panic is
//! caught by `with_env` and becomes a `RuntimeException`, so none unwinds into Java. The app is built with
//! `panic = "unwind"` for this (profile `app`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use jni::errors::{Error, ThrowRuntimeExAndDefault};
use jni::objects::{JByteArray, JClass, JString};
use jni::strings::JNIString;
use jni::sys::{jboolean, jint, jlong};
use jni::{Env, EnvUnowned, jni_str};
use serde::Deserialize;

use crate::check::{self, Clock, Phone};
use crate::data::{Endpoint, Pairing, Snapshot};
use crate::model::{self, AppModel, Event, Step};
use crate::notices::Notice;
use crate::{Refusal, json, list, net, pairing, texts};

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

export!(Java_org_universalsoftware_keygate_Core_pairingCodeWithUnlock(
    env, qr: JString<'a>, approval: JByteArray<'a>, connection: JByteArray<'a>, name: JString<'a>, unlock: JByteArray<'a>
) -> JString<'a> {
    let (qr, name) = (string(env, &qr)?, string(env, &name)?);
    let (approval, connection) = (take(env, &approval)?, take(env, &connection)?);
    let unlock = if unlock.is_null() { None } else { Some(take(env, &unlock)?) };
    text(env, pairing::code_with_unlock(&qr, &approval, &connection, &name, unlock.as_deref()))
});

export!(Java_org_universalsoftware_keygate_Core_pairMessage(
    env, qr: JString<'a>, approval: JByteArray<'a>, connection: JByteArray<'a>, name: JString<'a>) -> JByteArray<'a> {
    let (qr, name) = (string(env, &qr)?, string(env, &name)?);
    let (approval, connection) = (take(env, &approval)?, take(env, &connection)?);
    blob(env, pairing::message(&qr, &approval, &connection, &name))
});

export!(Java_org_universalsoftware_keygate_Core_pairMessageWithUnlock(
    env, qr: JString<'a>, approval: JByteArray<'a>, connection: JByteArray<'a>, name: JString<'a>, unlock: JByteArray<'a>
) -> JByteArray<'a> {
    let (qr, name) = (string(env, &qr)?, string(env, &name)?);
    let (approval, connection) = (take(env, &approval)?, take(env, &connection)?);
    let unlock = if unlock.is_null() { None } else { Some(take(env, &unlock)?) };
    blob(env, pairing::message_with_unlock(&qr, &approval, &connection, &name, unlock.as_deref()))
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

export!(Java_org_universalsoftware_keygate_Core_lockVault(env) -> JByteArray<'a> {
    blob(env, net::lock_vault())
});

export!(Java_org_universalsoftware_keygate_Core_warmUnlock(
    env,
    offer_plain: JByteArray<'a>,
    pairing_id: JByteArray<'a>,
    nonce: JByteArray<'a>,
    host_p384_pub: JByteArray<'a>,
    host_mlkem_ek: JByteArray<'a>,
    hours: jint
) -> JByteArray<'a> {
    let offer_plain = zeroize::Zeroizing::new(take(env, &offer_plain)?);
    let (id, nonce) = (take(env, &pairing_id)?, take(env, &nonce)?);
    let (host_p384_pub, host_mlkem_ek) = (take(env, &host_p384_pub)?, take(env, &host_mlkem_ek)?);
    blob(
        env,
        net::warm_unlock(&offer_plain, &id, &nonce, &host_p384_pub, &host_mlkem_ek, u32::try_from(hours).unwrap_or(0)),
    )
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

#[derive(Default)]
struct Models {
    last: i64,
    all: BTreeMap<i64, AppModel>,
}

static MODELS: Mutex<Models> = Mutex::new(Models { last: 0, all: BTreeMap::new() });

#[derive(Deserialize)]
struct ModelInit {
    pairing: Option<Pairing>,
    #[serde(rename = "keysUsable")]
    keys_usable: bool,
    notifications: String,
}

export!(Java_org_universalsoftware_keygate_Core_modelNew(env, init_json: JString<'a>, now_ms: jlong) -> jlong {
    let raw = string(env, &init_json)?;
    let Ok(init) = serde_json::from_str::<ModelInit>(&raw) else {
        return refuse(env, "Bad model init JSON.");
    };
    let model = AppModel::new(init.pairing, init.keys_usable, init.notifications, u64::try_from(now_ms).unwrap_or(0));
    let mut guard = MODELS.lock().unwrap_or_else(|e| e.into_inner());
    guard.last += 1;
    let handle = guard.last;
    guard.all.insert(handle, model);
    Ok(handle)
});

export!(Java_org_universalsoftware_keygate_Core_modelScreen(env, handle: jlong) -> JString<'a> {
    let guard = MODELS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(model) = guard.all.get(&handle) else {
        return refuse(env, "Unknown model handle.");
    };
    let step = Step { screen: model.screen().clone(), can_go_back: model.can_go_back(), effects: Vec::new() };
    env.new_string(serde_json::to_string(&step).unwrap_or_default())
});

export!(Java_org_universalsoftware_keygate_Core_modelDispatch(
    env, handle: jlong, event_json: JString<'a>, now_ms: jlong) -> JString<'a> {
    let raw = string(env, &event_json)?;
    let Ok(event) = serde_json::from_str::<Event>(&raw) else {
        return refuse(env, "Bad model event JSON.");
    };
    let mut guard = MODELS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(model) = guard.all.get_mut(&handle) else {
        return refuse(env, "Unknown model handle.");
    };
    let step = model.dispatch(event, u64::try_from(now_ms).unwrap_or(0));
    env.new_string(serde_json::to_string(&step).unwrap_or_default())
});

export!(Java_org_universalsoftware_keygate_Core_modelDrop(env, handle: jlong) -> jint {
    let mut guard = MODELS.lock().unwrap_or_else(|e| e.into_inner());
    guard.all.remove(&handle);
    let _ = env;
    Ok(0)
});

export!(Java_org_universalsoftware_keygate_Core_noticeOf(env, snapshot_json: JString<'a>) -> JString<'a> {
    let raw = string(env, &snapshot_json)?;
    let notice = if raw.is_empty() {
        Notice::of(None)
    } else {
        let Ok(snap) = serde_json::from_str::<Snapshot>(&raw) else {
            return refuse(env, "Bad snapshot JSON.");
        };
        Notice::of(Some(&snap))
    };
    env.new_string(serde_json::to_string(&notice).unwrap_or_default())
});

export!(Java_org_universalsoftware_keygate_Core_noticeText(
    env, notice_json: JString<'a>, locked: jboolean) -> JString<'a> {
    let raw = string(env, &notice_json)?;
    let Ok(notice) = serde_json::from_str::<Notice>(&raw) else {
        return refuse(env, "Bad notice JSON.");
    };
    let out = notice.text(locked).map(|t| serde_json::to_string(&t).unwrap_or_default()).unwrap_or_default();
    env.new_string(out)
});

export!(Java_org_universalsoftware_keygate_Core_noticeShownAfter(
    env, notice_json: JString<'a>, quiet: jboolean, up: jboolean) -> jboolean {
    let raw = string(env, &notice_json)?;
    let Ok(notice) = serde_json::from_str::<Notice>(&raw) else {
        return refuse(env, "Bad notice JSON.");
    };
    Ok(notice.shown_after(quiet, up))
});

export!(Java_org_universalsoftware_keygate_Core_noticeOutdates(
    env, notice_json: JString<'a>, title: JString<'a>) -> jboolean {
    let raw = string(env, &notice_json)?;
    let Ok(notice) = serde_json::from_str::<Notice>(&raw) else {
        return refuse(env, "Bad notice JSON.");
    };
    let t = if title.is_null() { None } else { Some(string(env, &title)?) };
    Ok(notice.outdates(t.as_deref()))
});

export!(Java_org_universalsoftware_keygate_Core_oneLine(
    env, input: JString<'a>, breaks: JString<'a>) -> JString<'a> {
    let (input, breaks) = (string(env, &input)?, string(env, &breaks)?);
    env.new_string(texts::one_line(&input, &breaks))
});

export!(Java_org_universalsoftware_keygate_Core_moreText(env, count: jint) -> JString<'a> {
    let count = usize::try_from(count).unwrap_or(0);
    env.new_string(texts::more(count))
});

export!(Java_org_universalsoftware_keygate_Core_durationText(env, seconds: jint) -> JString<'a> {
    let seconds = u32::try_from(seconds).unwrap_or(0);
    env.new_string(texts::duration(seconds))
});

export!(Java_org_universalsoftware_keygate_Core_mergeEndpoints(
    env, fresh_json: JString<'a>, old_json: JString<'a>) -> JString<'a> {
    let (fresh_raw, old_raw) = (string(env, &fresh_json)?, string(env, &old_json)?);
    let (Ok(fresh), Ok(old)) =
        (serde_json::from_str::<Vec<Endpoint>>(&fresh_raw), serde_json::from_str::<Vec<Endpoint>>(&old_raw))
    else {
        return refuse(env, "Bad endpoints JSON.");
    };
    let merged = model::merge_endpoints(&fresh, &old);
    env.new_string(serde_json::to_string(&merged).unwrap_or_default())
});

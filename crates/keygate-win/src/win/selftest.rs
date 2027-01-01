//! `selftest-hello`: checks on the real machine what only a person at it can confirm, with a credential of its own.

use std::sync::mpsc::channel;
use std::time::Duration;

use keygate_win::broker::{Hello, HelloResult};
use keygate_win::commands::HELLO_WAIT;

use super::hello::{WindowsHello, prompts};
use super::sys::session_locked;

fn prompt_open() -> bool {
    !prompts().is_empty()
}

fn sign(hello: &WindowsHello, message: &[u8]) -> Result<Vec<u8>, String> {
    let (sender, receiver) = channel::<HelloResult>();
    let request = hello.sign(message.to_vec(), Box::new(move |r| drop(sender.send(r))));
    match receiver.recv_timeout(HELLO_WAIT) {
        Ok(Ok(signature)) => Ok(signature.to_vec()),
        Ok(Err(e)) => Err(format!("signing did not complete: {e:?}")),
        Err(_) => {
            request.cancel();
            Err("no answer in time".into())
        }
    }
}

fn checks(hello: &WindowsHello) -> Result<(), String> {
    let message = b"keygate selftest challenge";
    println!("Approve the next TWO Windows Hello prompts.");
    let first = sign(hello, message)?;
    let second = sign(hello, message)?;
    println!("signature length {}: the two are {}", first.len(), if first == second { "IDENTICAL (good)" } else { "DIFFERENT" });
    if first != second {
        return Err("signatures differ, so keys could not be opened".into());
    }
    println!("A third prompt appears. DO NOT TOUCH IT: it is cancelled after 3 seconds.");
    let (sender, receiver) = channel::<HelloResult>();
    let request = hello.sign(message.to_vec(), Box::new(move |r| drop(sender.send(r))));
    if receiver.recv_timeout(Duration::from_secs(3)).is_ok() {
        return Err("the third prompt was answered before it could be cancelled".into());
    }
    let seen = prompt_open();
    request.cancel();
    let ended = receiver.recv_timeout(Duration::from_secs(3));
    std::thread::sleep(Duration::from_secs(1));
    println!("Hello window seen before cancelling: {seen}");
    println!("request ended after cancelling: {}", ended.is_ok());
    if prompt_open() {
        return Err("the Hello window is STILL OPEN after cancelling; close it by hand".into());
    }
    println!("Hello window closed after cancelling: {}", if seen { "yes (good)" } else { "unknown, it was never found" });
    Ok(())
}

pub fn run() -> Result<(), String> {
    if session_locked() {
        return Err("the screen is locked".into());
    }
    if prompt_open() {
        return Err("a Windows Hello prompt is already open".into());
    }
    let mut random = [0; 8];
    getrandom::fill(&mut random).map_err(|_| "no random numbers")?;
    // A name of its own, so no existing credential is ever touched.
    let name = format!("keygate-selftest-{:016x}", u64::from_le_bytes(random));
    let hello = WindowsHello::new(&name, None);
    println!("Making the throwaway credential {name} (Windows Hello asks).");
    hello.create(HELLO_WAIT)?;
    let result = checks(&hello);
    match hello.delete() {
        Ok(()) => println!("throwaway credential deleted"),
        Err(e) => println!("could not delete {name}: {e}"),
    }
    result
}

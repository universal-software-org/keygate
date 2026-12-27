//! The buttons of the Keys page. The entries themselves are painted by `window`.

use std::time::Duration;

use keygate_win::broker::KeysView;
use keygate_win::forms::Open;
use keygate_win::main_window::Page;

use super::controls::{enable, set_text};
use super::ui::state;
use super::window::{COPY, EDIT, ID_KEYS, ID_REMOVED, MORE, REMOVE, View, waiting};
use super::{form, sys, times};

pub(super) const COPY_LABEL: &str = "Copy public key";

/// Nothing that starts a job while one is out; and what the copy buttons say.
pub(super) fn update(view: &View, keys: &KeysView, now: Duration) {
    let Some((hello, copied)) = state(|s| (s.forms.hello(), s.copied)) else { return };
    for &(button, id, _) in &view.buttons {
        match id {
            ID_KEYS..ID_REMOVED => match (id - ID_KEYS) % 10 {
                COPY => {
                    let copied = keys.keys.get((id - ID_KEYS) / 10).is_some_and(|k| copied.shows(k.key, now));
                    set_text(button, if copied { "Copied" } else { COPY_LABEL });
                }
                _ => enable(button, !hello),
            },
            ID_REMOVED.. => enable(button, !hello),
            _ => {}
        }
    }
}

/// A button of the list. The entry it stands for is the one the user saw.
pub(super) fn command(id: usize) {
    let Some((window, keys, page)) = state(|s| {
        let window = s.view.as_ref().map(|v| v.window);
        window.map(|w| (w, s.keys.clone(), s.waiting.main.page()))
    })
    .flatten() else {
        return;
    };
    if page != Page::Keys {
        return;
    }
    match id {
        ID_KEYS..ID_REMOVED => {
            let Some(key) = keys.keys.get((id - ID_KEYS) / 10) else { return };
            match (id - ID_KEYS) % 10 {
                COPY if sys::copy_text(window, &key.public_line) => {
                    state(|s| s.copied.set(key.key, super::controls::now()));
                }
                EDIT => form::open(Open::Edit(key.key)),
                REMOVE => form::open(Open::Remove(key.key)),
                MORE => {
                    let button = super::window::view().and_then(|v| v.buttons.iter().find(|b| b.1 == id).map(|b| b.0));
                    // By the key, as the list may have changed while the menu was open.
                    match button.and_then(times::pick_key) {
                        Some(true) if waiting(|w| w.main.page()) == Some(Page::Keys) => form::open(Open::Edit(key.key)),
                        Some(false) if waiting(|w| w.main.page()) == Some(Page::Keys) => form::open(Open::Remove(key.key)),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        _ => {
            if let Some(removed) = keys.removed.get((id - ID_REMOVED) / 10) {
                form::open(Open::Restore(removed.file.clone()));
            }
        }
    }
}

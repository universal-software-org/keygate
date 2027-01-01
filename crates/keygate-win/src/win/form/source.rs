//! Where the key to import comes from: a file in `.ssh`, a file of the user's choice or the clipboard, and its
//! passphrase. A pasted key never goes into a control, only into [`keygate_win::forms`].

use std::path::Path;

use keygate_win::forms::SshCandidate;
use zeroize::Zeroizing;

use super::*;

/// The ids of this module start here, above those of the texts that are placed in turn.
pub(super) const ID_FIRST: usize = 660;
const ID_PASTE: usize = ID_FIRST;
const ID_CLEAR_PASTE: usize = 661;
pub(super) const ID_PASSPHRASE: usize = 662;
const ID_SSH_LABEL: usize = 664;
const ID_SSH_MORE: usize = 665;
const ID_SOURCE_LABEL: usize = 666;
const ID_CHIP: usize = 667;
pub(super) const ID_CLIP_WARNING: usize = 668;
const ID_PASS_LABEL: usize = 669;
/// The row of the key `n` of the `.ssh` folder. Past the server ticks.
const ID_SSH: usize = 900;
/// More rows are not worth their room; the rest is reached with "Browse...".
const SSH_ROWS: usize = 4;
/// About the height of the form without its rows: a screen with more room than this shows more of them.
const WITHOUT_ROWS: i32 = 640;
const ROW: i32 = 44;
/// How the row of the chosen key ends.
const SELECTED: &str = " \u{b7} Selected";
const ES_PASSWORD: u32 = 0x20;

/// What decides which controls show.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Shape {
    pasted: bool,
    warning: bool,
    encrypted: bool,
}

fn shape() -> Shape {
    sheet(|s| Shape { pasted: s.pasted.is_some(), warning: s.clipboard_warning.is_some(), encrypted: s.encrypted })
        .unwrap_or_default()
}

pub(super) fn is_row(id: usize) -> bool {
    (ID_SSH..ID_SSH + SSH_ROWS).contains(&id)
}

/// Makes the controls, in the order of the Tab key. Returns the texts among them with their look.
///
/// # Safety
/// Not while the shared state is borrowed.
pub(super) unsafe fn build(window: HWND, path: &str) -> Vec<(HWND, Look)> {
    let keys = sheet(|s| s.ssh_keys.len()).unwrap_or_default();
    let mut texts = vec![];
    let mut text = |id, label: &str, look| {
        if let Some(control) = child(window, w!("STATIC"), label, STATIC_STYLE, WINDOW_EX_STYLE(0), id) {
            texts.push((control, look));
        }
    };
    // SAFETY: our own window, on the thread that owns it.
    unsafe {
        if keys > 0 {
            text(ID_SSH_LABEL, "Found in ~/.ssh", Look::Label);
            for n in 0..keys.min(SSH_ROWS) {
                push_button(window, ID_SSH + n, "");
            }
            text(ID_SSH_MORE, "", Look::Faint);
        }
        text(ID_SOURCE_LABEL, "Key file or clipboard", Look::Label);
        push_edit(window, ID_PATH, path, 0);
        push_button(window, ID_BROWSE, "Browse...");
        push_button(window, ID_PASTE, "Paste from clipboard");
        text(ID_CHIP, "", Look::Plain);
        push_button(window, ID_CLEAR_PASTE, "Clear");
        text(ID_CLIP_WARNING, "", Look::Plain);
        text(ID_PASS_LABEL, "Passphrase", Look::Label);
        push_edit(window, ID_PASSPHRASE, "", ES_PASSWORD);
    }
    texts
}

fn show(control: HWND, on: bool) {
    // SAFETY: our own control.
    let _ = unsafe { ShowWindow(control, if on { SW_SHOWNA } else { SW_HIDE }) };
}

/// Places the controls below `y`, and hides those that have nothing to say. `screen`: the height there is, at 96 DPI.
pub(super) fn layout(
    view: &FormView,
    dpi: i32,
    screen: i32,
    y: &mut i32,
    placed: &mut Vec<(HWND, i32, i32, i32, i32)>,
    boxes: &mut Vec<(HWND, RECT)>,
    height: &dyn Fn(HWND, i32) -> i32,
) {
    let shape = shape();
    let (left, inner, gap) = (px(MARGIN, dpi), px(INNER, dpi), px(10, dpi));
    let find = |id| control(view.window, id);
    let text = |y: &mut i32, placed: &mut Vec<_>, id, after: i32| {
        if let Some(text) = find(id) {
            let tall = height(text, inner);
            placed.push((text, left, *y, inner, tall));
            *y += tall + px(after, dpi);
        }
    };
    if find(ID_SSH).is_some() {
        text(y, placed, ID_SSH_LABEL, 4);
        let fit = ((screen - WITHOUT_ROWS) / (ROW + 4)).clamp(1, SSH_ROWS as i32) as usize;
        for (n, row) in (0..SSH_ROWS).filter_map(|n| Some((n, find(ID_SSH + n)?))) {
            show(row, n < fit);
            if n < fit {
                placed.push((row, left, *y, inner, px(ROW, dpi)));
                *y += px(ROW + 4, dpi);
            }
        }
        let more = sheet(|s| s.ssh_keys.len().saturating_sub(fit)).unwrap_or_default();
        if let Some(label) = find(ID_SSH_MORE) {
            set_text(label, &format!("{more} more: use Browse."));
            show(label, more > 0);
        }
        if more > 0 {
            text(y, placed, ID_SSH_MORE, 0);
        }
        *y += gap;
    }
    text(y, placed, ID_SOURCE_LABEL, 4);
    if let Some(browse) = find(ID_BROWSE) {
        placed.push((browse, left + inner - px(96, dpi), *y, px(96, dpi), px(BOX, dpi)));
    }
    place_edit(view.window, dpi, y, placed, boxes, ID_PATH, inner - px(104, dpi));
    *y += gap;

    let shown = [
        (ID_PASTE, !shape.pasted),
        (ID_CHIP, shape.pasted),
        (ID_CLEAR_PASTE, shape.pasted),
        (ID_CLIP_WARNING, shape.warning),
        (ID_PASS_LABEL, shape.encrypted),
        (ID_PASSPHRASE, shape.encrypted),
    ];
    for (id, on) in shown {
        if let Some(control) = find(id) {
            show(control, on);
        }
    }
    if shape.pasted {
        if let (Some(chip), Some(clear)) = (find(ID_CHIP), find(ID_CLEAR_PASTE)) {
            let width = inner - px(80, dpi);
            let tall = height(chip, width).max(px(BOX, dpi));
            placed.push((chip, left, *y, width, tall));
            placed.push((clear, left + inner - px(72, dpi), *y, px(72, dpi), px(BOX, dpi)));
            *y += tall + gap;
        }
        if shape.warning {
            text(y, placed, ID_CLIP_WARNING, 10);
        }
    } else if let Some(paste) = find(ID_PASTE) {
        placed.push((paste, left, *y, px(180, dpi), px(BOX, dpi)));
        *y += px(BOX, dpi) + gap;
    }
    if shape.encrypted {
        text(y, placed, ID_PASS_LABEL, 4);
        place_edit(view.window, dpi, y, placed, boxes, ID_PASSPHRASE, inner);
        *y += gap;
    }
    with_view(|v| v.source = shape);
}

/// A row's two lines: the file and whether it is chosen or encrypted, then what the key is.
fn row_words(key: &SshCandidate, chosen: bool) -> String {
    let mut words = key.file_name.clone();
    if key.encrypted {
        words.push_str(" \u{b7} Encrypted");
    }
    if chosen {
        words.push_str(SELECTED);
    }
    let about = if key.comment.is_empty() { &key.fingerprint } else { &key.comment };
    format!("{words}\n{about}")
}

/// Brings the controls in step with the state.
pub(super) fn refresh(view: &FormView, editable: bool) {
    let Some((rows, chip, warning, no_passphrase)) = sheet(|s| {
        let chosen = |k: &SshCandidate| k.path == Path::new(&s.path);
        let rows: Vec<String> = s.ssh_keys.iter().take(SSH_ROWS).map(|k| row_words(k, chosen(k))).collect();
        let kind = if s.encrypted { "Encrypted Ed25519 \u{b7} " } else { "" };
        let chip = s.pasted_fingerprint.as_ref().map(|f| format!("From clipboard \u{b7} {kind}{f}"));
        (rows, chip.unwrap_or_default(), s.clipboard_warning.clone().unwrap_or_default(), s.passphrase.0.is_empty())
    }) else {
        return;
    };
    let find = |id| control(view.window, id);
    for (n, words) in rows.iter().enumerate() {
        if let Some(row) = find(ID_SSH + n) {
            set_text(row, words);
            enable(row, editable);
        }
    }
    for (id, words) in [(ID_CHIP, chip), (ID_CLIP_WARNING, warning)] {
        if let Some(text) = find(id) {
            set_text(text, &words);
        }
    }
    for id in [ID_PASTE, ID_CLEAR_PASTE, ID_PASSPHRASE, ID_IMPORT_ANOTHER] {
        if let Some(control) = find(id) {
            enable(control, editable);
        }
    }
    if no_passphrase {
        wipe(view.window);
    }
    if view.built == Some(Kind::Import) && view.source != shape() {
        super::layout(false);
    }
}

/// Empties the passphrase's box, without reading it.
pub(super) fn wipe(window: HWND) {
    if let Some(edit) = control(window, ID_PASSPHRASE) {
        // SAFETY: our own control and a constant string.
        unsafe {
            if GetWindowTextLengthW(edit) > 0 {
                let _ = SetWindowTextW(edit, w!(""));
            }
        }
    }
}

/// A click or typing here. False: the control is none of these.
pub(super) fn command(view: &FormView, id: usize, code: u32) -> bool {
    let clicked = matches!(code, BN_CLICKED | BN_DOUBLECLICKED);
    match id {
        // A second click of a double click would read the clipboard that the first one emptied.
        ID_PASTE if code == BN_CLICKED => paste(view.window),
        ID_CLEAR_PASTE if clicked => {
            state(|s| s.forms.clear_pasted());
            super::refresh();
            focus(view.window, ID_PASTE);
        }
        ID_PASSPHRASE if code == EN_CHANGE => {
            if let Some(edit) = control(view.window, id) {
                let passphrase = read_secret(edit);
                state(|s| s.forms.set_passphrase(passphrase));
            }
        }
        ID_IMPORT_ANOTHER if clicked => {
            let home = std::env::var_os("USERPROFILE").unwrap_or_default();
            state(|s| s.forms.import_another(&s.keys, Path::new(&home)));
            sync();
        }
        _ if is_row(id) && clicked => {
            state(|s| s.forms.pick_ssh(id - ID_SSH));
            super::refresh();
        }
        _ => return false,
    }
    true
}

fn focus(window: HWND, id: usize) {
    if let Some(control) = control(window, id) {
        // SAFETY: our own control.
        let _ = unsafe { SetFocus(Some(control)) };
    }
}

/// Takes the key off the clipboard.
fn paste(window: HWND) {
    // Nothing is taken that would be ignored.
    if state(|s| s.forms.editable()) != Some(true) {
        return;
    }
    let text = sys::take_text(window, MAX_KEY_TEXT as usize).unwrap_or_default();
    let warning =
        sys::clipboard_history_on().then(|| "Clipboard history is on. Open Win+V to remove the copy after importing.".to_owned());
    state(|s| s.forms.set_pasted(text, warning));
    super::refresh();
    let next = match sheet(|s| (s.pasted.is_some(), s.encrypted)) {
        Some((true, true)) => ID_PASSPHRASE,
        Some((true, false)) => ID_NAME,
        _ => ID_PASTE,
    };
    focus(window, next);
}

fn read_secret(edit: HWND) -> Zeroizing<String> {
    // SAFETY: reads the text of our own window into a buffer of the length the system said.
    unsafe {
        let mut units = Zeroizing::new(vec![0u16; GetWindowTextLengthW(edit) as usize + 1]);
        let length = GetWindowTextW(edit, &mut units) as usize;
        sys::secret_text(&units[..length])
    }
}

/// A row of the `.ssh` folder: a button with its two lines at the left. The chosen one has a coloured edge.
///
/// # Safety
/// `dc` must be a valid device context.
pub(super) unsafe fn draw_row(dc: HDC, area: RECT, label: &str, theme: &Theme, dpi: i32, state: &Press) {
    let (name, about) = label.split_once('\n').unwrap_or((label, ""));
    let chosen = name.ends_with(SELECTED);
    let fonts = fonts(dpi);
    let line = DT_SINGLELINE | DT_END_ELLIPSIS;
    let words = RECT { left: area.left + px(10, dpi), top: area.top + px(4, dpi), right: area.right - px(10, dpi), ..area };
    // SAFETY: the caller's context.
    unsafe {
        draw::button(dc, area, "", theme, dpi, theme.bg, ButtonLook::Plain, ROUND, state);
        if chosen {
            let bar = RECT {
                left: area.left,
                top: area.top + px(7, dpi),
                right: area.left + px(3, dpi),
                bottom: area.bottom - px(7, dpi),
            };
            draw::fill(dc, bar, theme.accent);
        }
        let ink = if state.disabled { theme.disabled } else { theme.ink };
        draw::words(dc, &fonts.body, ink, name, words, line);
        draw::words(dc, &fonts.small, theme.dim, about, RECT { top: words.top + px(19, dpi), ..words }, line);
    }
}

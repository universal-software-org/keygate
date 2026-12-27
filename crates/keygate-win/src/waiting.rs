//! The requests that wait: how the prompt lays them out and what each button may act on, with no Win32 in it. Every `now`
//! is on the [`crate::broker::Clock::now`] scale.
//!
//! The point of the 500 ms rules: nothing is approved or denied that the user cannot have meant, because it was not there,
//! or not where it is now, when they reached for it.

use std::collections::BTreeSet;
use std::time::Duration;

use keygate_core::machine::{RequestId, WindowTime};

use crate::broker::{Choice, RowView, Server};
use crate::main_window::Main;

/// How long input is ignored after something appears or moves, and how long a row must be in view before
/// "Allow selected once" takes it.
pub const DEAF: Duration = Duration::from_millis(500);

/// What a button asks of the broker.
pub type Click = (Vec<RequestId>, Choice);

/// What the prompt shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Hidden,
    /// One request in full, with all of its buttons. `back`: it was opened from the list.
    One {
        id: RequestId,
        back: bool,
    },
    List,
}

/// One waiting row.
#[derive(Debug)]
pub struct Item {
    pub view: RowView,
    pub ticked: bool,
    /// Since when it has been fully in view without a break.
    in_view: Option<Duration>,
    /// It has been in view long enough once.
    seen: bool,
}

impl Item {
    fn was_seen(&self, now: Duration) -> bool {
        self.seen || self.in_view.is_some_and(|since| now >= since + DEAF)
    }

    fn leave_view(&mut self, now: Duration) {
        self.seen = self.was_seen(now);
        self.in_view = None;
    }
}

#[derive(Debug, Default)]
pub struct Waiting {
    rows: Vec<Item>,
    /// Rows the broker says are waiting for Hello. Not empty: Hello is up.
    at_hello: BTreeSet<RequestId>,
    /// Hello is asked for a job: the vault, a key or the phone.
    managing: bool,
    /// The vault is locked: rows can only be denied.
    locked: bool,
    /// The row that was opened from the list.
    picked: Option<RequestId>,
    /// When the prompt last appeared.
    appeared: Option<Duration>,
    /// When rows or buttons last moved.
    moved: Option<Duration>,
    /// What "Allow selected once" said it would allow when its count was last shown.
    offered: BTreeSet<RequestId>,
    /// The main window, which lists the rows while the vault is locked.
    pub main: Main,
}

impl Waiting {
    /// Oldest first, which is top to bottom.
    pub fn rows(&self) -> &[Item] {
        &self.rows
    }

    /// The prompt is up exactly while something waits.
    pub fn visible(&self) -> bool {
        !self.rows.is_empty()
    }

    pub fn layout(&self) -> Layout {
        match (&self.rows[..], self.picked) {
            ([], _) => Layout::Hidden,
            ([only], _) => Layout::One { id: only.view.id, back: false },
            (_, Some(id)) => Layout::One { id, back: true },
            _ => Layout::List,
        }
    }

    pub fn in_hello(&self) -> bool {
        !self.at_hello.is_empty()
    }

    pub fn at_hello(&self, id: RequestId) -> bool {
        self.at_hello.contains(&id)
    }

    /// Hello's prompt is up, for rows or for a key: nothing can be approved.
    pub fn blocked(&self) -> bool {
        self.in_hello() || self.managing
    }

    /// In front of everything while something waits for an answer, but never in front of Hello's prompt.
    pub fn topmost(&self) -> bool {
        self.visible() && !self.blocked()
    }

    pub fn locked(&self) -> bool {
        self.locked
    }

    /// The vault locked or was unlocked. Buttons change under the pointer then, and unlocking must not turn into approving.
    pub fn set_locked(&mut self, locked: bool, now: Duration) {
        if locked == self.locked {
            return;
        }
        self.locked = locked;
        self.moved = Some(now);
        self.offered.clear();
        self.rows.iter_mut().for_each(|r| r.leave_view(now));
        self.main.set_locked(locked, now);
    }

    fn item(&self, id: RequestId) -> Option<&Item> {
        self.rows.iter().find(|r| r.view.id == id)
    }

    /// Whether the prompt's buttons are ignored altogether.
    pub fn deaf(&self, now: Duration) -> bool {
        !self.visible() || [self.appeared, self.moved].into_iter().flatten().any(|at| now < at + DEAF)
    }

    /// The prompt's "Unlock" button.
    pub fn may_unlock(&self, now: Duration) -> bool {
        self.locked && !self.deaf(now) && !self.blocked()
    }

    /// Whether a button of the main window that leads to Hello or to pairing counts now.
    pub fn may_start(&self, now: Duration) -> bool {
        !self.main.deaf(now) && !self.blocked()
    }

    /// Whether "Lock now" counts, which Hello's prompt does not stop.
    pub fn may_lock(&self, now: Duration) -> bool {
        !self.main.deaf(now)
    }

    /// "Deny" beside a row on the locked main window.
    pub fn deny_listed(&self, id: RequestId, now: Duration) -> Option<Click> {
        if !self.locked || self.main.deaf(now) {
            return None;
        }
        self.item(id)?;
        Some((vec![id], Choice::Deny))
    }

    /// A new row. True: the prompt was hidden and is now to be shown, in front but without the keyboard.
    pub fn arrive(&mut self, view: RowView, now: Duration) -> bool {
        // Listed once, whatever is said twice.
        if self.item(view.id).is_some() {
            return false;
        }
        let present = !self.visible();
        if present {
            self.appeared = Some(now);
        }
        // A row that appears moves buttons, or puts the list where the large layout was.
        self.moved = Some(now);
        self.main.shifted(now);
        let ticked = view.session.is_some() && matches!(view.server, Server::Pinned(_));
        self.rows.push(Item { view, ticked, in_view: None, seen: false });
        present
    }

    /// The row has its answer, however that came about.
    pub fn remove(&mut self, id: RequestId, now: Duration) {
        let before = self.rows.len();
        self.rows.retain(|r| r.view.id != id);
        if self.rows.len() == before {
            return;
        }
        self.moved = Some(now);
        self.main.shifted(now);
        self.offered.remove(&id);
        // With one row left there is no list to go back to, now or when another arrives.
        if self.picked == Some(id) || self.rows.len() < 2 {
            self.picked = None;
        }
    }

    /// Buttons of the prompt are now in another place.
    pub fn shifted(&mut self, now: Duration) {
        self.moved = Some(now);
    }

    /// The rows that wait for Hello; none: Hello is done. True: bring the prompt back to the front.
    pub fn approving(&mut self, rows: Vec<RequestId>, now: Duration) -> bool {
        let was = self.in_hello();
        self.at_hello = rows.into_iter().collect();
        if self.in_hello() {
            self.offered.clear();
            self.rows.iter_mut().for_each(|r| r.leave_view(now));
            return false;
        }
        let back = was && self.visible();
        if back {
            self.appeared = Some(now);
        }
        back
    }

    /// A job on the vault, a key or the phone waits for Hello, or has ended. True: bring the prompt back to the front.
    pub fn managing(&mut self, on: bool, now: Duration) -> bool {
        let was = std::mem::replace(&mut self.managing, on);
        if on {
            self.offered.clear();
            self.rows.iter_mut().for_each(|r| r.leave_view(now));
            return false;
        }
        let back = was && !self.blocked() && self.visible();
        if back {
            self.appeared = Some(now);
        }
        back
    }

    /// The prompt was minimised and is being shown again.
    pub fn reappeared(&mut self, now: Duration) {
        self.appeared = Some(now);
    }

    /// Which rows are fully in view right now. To be told after every change, and as time passes.
    pub fn seen(&mut self, in_view: &[RequestId], now: Duration) {
        // Behind Hello's prompt or with the vault locked, nothing is in view to be approved.
        let looking = !self.blocked() && !self.locked;
        for row in &mut self.rows {
            if looking && in_view.contains(&row.view.id) {
                row.in_view.get_or_insert(now);
                row.seen = row.was_seen(now);
            } else {
                row.leave_view(now);
            }
        }
    }

    /// Works out what "Allow selected once" would allow, for its label. A click then takes no more than this.
    pub fn refresh(&mut self, now: Duration) -> usize {
        self.offered = match self.blocked() || self.locked || self.layout() != Layout::List {
            true => BTreeSet::new(),
            false => self.rows.iter().filter(|r| r.ticked && r.was_seen(now)).map(|r| r.view.id).collect(),
        };
        self.offered.len()
    }

    pub fn offered(&self) -> usize {
        self.offered.len()
    }

    /// The list, if its buttons count now.
    fn list(&self, now: Duration) -> Option<&[Item]> {
        (!self.deaf(now) && self.layout() == Layout::List).then_some(&self.rows[..])
    }

    pub fn tick(&mut self, id: RequestId, now: Duration) {
        if self.list(now).is_some()
            && let Some(row) = self.rows.iter_mut().find(|r| r.view.id == id)
        {
            row.ticked = !row.ticked;
        }
    }

    /// A click on a row's words in the list: show it large.
    pub fn open_row(&mut self, id: RequestId, now: Duration) {
        if self.list(now).is_some() && self.item(id).is_some() {
            self.picked = Some(id);
            self.moved = Some(now);
        }
    }

    /// "Back to the list".
    pub fn back(&mut self, now: Duration) {
        if !self.deaf(now) && self.picked.take().is_some() {
            self.moved = Some(now);
        }
    }

    /// The row, if it is the one drawn large and its buttons count now.
    fn large(&self, id: RequestId, now: Duration) -> Option<&Item> {
        let shown = matches!(self.layout(), Layout::One { id: shown, .. } if shown == id);
        self.item(id).filter(|_| shown && !self.deaf(now))
    }

    /// The row, if it can be approved here now.
    fn approvable(&self, id: RequestId, now: Duration) -> Option<&Item> {
        self.large(id, now).filter(|_| !self.blocked() && !self.locked)
    }

    pub fn once(&self, id: RequestId, now: Duration) -> Option<Click> {
        self.approvable(id, now)?;
        Some((vec![id], Choice::Once))
    }

    /// `time`: any of them, whichever the row offers first.
    pub fn window(&self, id: RequestId, time: WindowTime, now: Duration) -> Option<Click> {
        self.approvable(id, now).filter(|r| r.view.window.is_some())?;
        Some((vec![id], Choice::Window(time)))
    }

    pub fn deny(&self, id: RequestId, now: Duration) -> Option<Click> {
        self.large(id, now)?;
        Some((vec![id], Choice::Deny))
    }

    /// The time that the row's own button stands for, if the button counts now.
    pub fn time_of(&self, id: RequestId, now: Duration) -> Option<WindowTime> {
        self.approvable(id, now)?.view.window
    }

    pub fn approve_ticked(&self, now: Duration) -> Option<Click> {
        let rows = self.list(now).filter(|_| !self.blocked() && !self.locked)?;
        let still = |r: &&Item| r.ticked && self.offered.contains(&r.view.id);
        let rows: Vec<RequestId> = rows.iter().filter(still).map(|r| r.view.id).collect();
        (!rows.is_empty()).then_some((rows, Choice::Once))
    }

    pub fn deny_all(&self, now: Duration) -> Option<Click> {
        let rows = self.list(now)?.iter().map(|r| r.view.id).collect();
        Some((rows, Choice::Deny))
    }

    /// Esc or the X of the prompt: every waiting row is denied and the prompt goes.
    pub fn close(&mut self, now: Duration) -> Option<Click> {
        if self.deaf(now) {
            return None;
        }
        let rows = self.rows.drain(..).map(|r| r.view.id).collect();
        self.at_hello.clear();
        self.offered.clear();
        self.picked = None;
        self.main.shifted(now);
        Some((rows, Choice::Deny))
    }
}

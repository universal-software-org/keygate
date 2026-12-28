//! The main window's pages, and when its buttons count. No Win32 in it. It is opened by the user only, and a request never
//! moves it to the front; what waits is in the prompt, and while the vault is locked also listed here.

use std::time::Duration;

use crate::waiting::DEAF;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    /// The only one while the vault is locked: the unlock, and what waits for it.
    Locked,
    #[default]
    Allowed,
    History,
    Keys,
    Phone,
    About,
}

#[derive(Debug, Default)]
pub struct Main {
    visible: bool,
    page: Page,
    locked: bool,
    /// When it last appeared.
    appeared: Option<Duration>,
    /// When what is on it last moved.
    moved: Option<Duration>,
}

impl Main {
    pub fn visible(&self) -> bool {
        self.visible
    }

    pub fn page(&self) -> Page {
        self.page
    }

    /// The menu, top to bottom. Locked, there is Locked (and About via tray/footer, with no left menu).
    pub fn pages(&self) -> &'static [Page] {
        match self.locked {
            true => &[Page::Locked, Page::About],
            false => &[Page::Allowed, Page::History, Page::Keys, Page::Phone, Page::About],
        }
    }

    /// The user asked for the window.
    pub fn open(&mut self, now: Duration) {
        if !self.visible {
            self.visible = true;
            self.appeared = Some(now);
        }
    }

    /// The window was minimised and is being shown again.
    pub fn reappeared(&mut self, now: Duration) {
        self.appeared = Some(now);
    }

    /// Esc or the X: it only goes. Nothing is denied from here.
    pub fn close(&mut self) {
        self.visible = false;
    }

    pub fn select(&mut self, page: Page, now: Duration) {
        if page != self.page && self.pages().contains(&page) {
            self.page = page;
            self.moved = Some(now);
        }
    }

    /// Buttons came, went or are now somewhere else.
    pub fn shifted(&mut self, now: Duration) {
        self.moved = Some(now);
    }

    pub(crate) fn set_locked(&mut self, locked: bool, now: Duration) {
        self.locked = locked;
        self.moved = Some(now);
        if locked || !self.pages().contains(&self.page) {
            self.page = if locked { Page::Locked } else { Page::Allowed };
        }
    }

    /// Whether its buttons are ignored altogether.
    pub fn deaf(&self, now: Duration) -> bool {
        !self.visible || [self.appeared, self.moved].into_iter().flatten().any(|at| now < at + DEAF)
    }
}

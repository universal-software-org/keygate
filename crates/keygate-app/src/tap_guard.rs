//! A tap that was meant for something else must not approve: buttons do not count for half a second after they appear
//! or after what is under them changes.

/// Minimum milliseconds buttons must remain stable before a tap counts.
pub const WAIT_MS: u64 = 500;

#[derive(Clone, Debug)]
pub struct TapGuard {
    since: u64,
}

impl TapGuard {
    pub fn new(now_ms: u64) -> Self {
        Self { since: now_ms }
    }

    pub fn changed(&mut self, now_ms: u64) {
        self.since = now_ms;
    }

    pub fn counts(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.since) >= WAIT_MS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_before_wait_ms_and_allows_at_wait_ms() {
        let mut guard = TapGuard::new(1000);
        assert!(!guard.counts(1000));
        assert!(!guard.counts(1499));
        assert!(guard.counts(1500));
        guard.changed(1600);
        assert!(!guard.counts(2099));
        assert!(guard.counts(2100));
    }
}

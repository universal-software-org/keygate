//! Monotonic-with-sleep and wall clocks for Unix hosts.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keygate_host::broker::Clock;

use crate::sys;

#[derive(Clone, Copy, Default)]
pub struct UnixClock;

impl Clock for UnixClock {
    fn now(&self) -> Duration {
        sys::monotonic_now()
    }

    fn wall(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }
}

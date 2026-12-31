//! Pure view-model and formatting helpers for `keygate-ui` (headless, no Slint window required).

use std::time::Instant;

use keygate_wire::ui::{MainPage, PromptRow};

/// Maximum number of rows visible above the initial scroll fold in the multi-request list.
/// Only rows at index `< INITIAL_FOLD_ROWS` may be pre-ticked by default.
pub const INITIAL_FOLD_ROWS: usize = 2;

/// Formats a window duration in seconds for the approval button label.
pub fn format_window_label(secs: u32) -> String {
    match secs {
        0 => String::new(),
        s if s % 3600 == 0 => {
            let h = s / 3600;
            if h == 1 { "1 hour".into() } else { format!("{h} hours") }
        }
        s if s % 60 == 0 => {
            let m = s / 60;
            if m == 1 { "1 min".into() } else { format!("{m} min") }
        }
        s => format!("{s}s"),
    }
}

/// Maps [`MainPage`] to the sidebar index in `ui/main.slint`.
pub fn page_to_index(page: MainPage) -> i32 {
    match page {
        MainPage::Locked => 0,
        MainPage::Allowed => 1,
        MainPage::History => 2,
        MainPage::Keys => 3,
        MainPage::Phone => 4,
        MainPage::About => 5,
    }
}

/// Maps a sidebar index from `ui/main.slint` back to [`MainPage`].
pub fn index_to_page(index: i32) -> Option<MainPage> {
    match index {
        0 => Some(MainPage::Locked),
        1 => Some(MainPage::Allowed),
        2 => Some(MainPage::History),
        3 => Some(MainPage::Keys),
        4 => Some(MainPage::Phone),
        5 => Some(MainPage::About),
        _ => None,
    }
}

/// Returns remaining whole seconds rounded up (minimum 0).
pub fn countdown_secs(deadline: Instant, now: Instant) -> i32 {
    let rem = deadline.saturating_duration_since(now);
    let secs = rem.as_secs();
    let rounded = if rem.subsec_nanos() > 0 { secs.saturating_add(1) } else { secs };
    rounded.min(i32::MAX as u64) as i32
}

/// Default checkbox state for multi-request approval lists.
/// Matches host policy: only pre-tick known-server requests with a named session.
pub fn default_ticked(row: &PromptRow) -> bool {
    row.known_server && !row.session.is_empty()
}

/// Default checkbox state respecting the initial scroll fold: rows at index `>= INITIAL_FOLD_ROWS`
/// always start unticked so "Allow selected once" never approves unseen rows.
pub fn default_ticked_at(row: &PromptRow, index: usize) -> bool {
    index < INITIAL_FOLD_ROWS && default_ticked(row)
}

/// Returns the request IDs of all ticked rows in display order.
pub fn selected_request_ids(rows: &[PromptRow], ticked: &[bool]) -> Vec<u64> {
    rows.iter().zip(ticked.iter()).filter_map(|(r, &on)| on.then_some(r.request_id)).collect()
}

/// Display text for an empty session name.
pub fn display_session(session: &str) -> &str {
    if session.is_empty() { "no session" } else { session }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sample_row(id: u64, session: &str, known_server: bool) -> PromptRow {
        PromptRow {
            request_id: id,
            session: session.into(),
            server: "prod-01".into(),
            key: "id_ed25519".into(),
            command: "uptime".into(),
            left_ms: 30_000,
            window_secs: 3600,
            shared: false,
            known_server,
        }
    }

    #[test]
    fn window_label_formats_standard_durations() {
        assert_eq!(format_window_label(0), "");
        assert_eq!(format_window_label(45), "45s");
        assert_eq!(format_window_label(60), "1 min");
        assert_eq!(format_window_label(900), "15 min");
        assert_eq!(format_window_label(3600), "1 hour");
        assert_eq!(format_window_label(14_400), "4 hours");
        assert_eq!(format_window_label(72_000), "20 hours");
    }

    #[test]
    fn page_index_round_trips() {
        let pages = [
            MainPage::Locked,
            MainPage::Allowed,
            MainPage::History,
            MainPage::Keys,
            MainPage::Phone,
            MainPage::About,
        ];
        for (i, page) in pages.into_iter().enumerate() {
            assert_eq!(page_to_index(page), i as i32);
            assert_eq!(index_to_page(i as i32), Some(page));
        }
        assert_eq!(index_to_page(-1), None);
        assert_eq!(index_to_page(6), None);
    }

    #[test]
    fn countdown_rounds_up_and_clamps_zero() {
        let now = Instant::now();
        assert_eq!(countdown_secs(now, now), 0);
        assert_eq!(countdown_secs(now - Duration::from_secs(5), now), 0);
        assert_eq!(countdown_secs(now + Duration::from_millis(100), now), 1);
        assert_eq!(countdown_secs(now + Duration::from_secs(30), now), 30);
    }

    #[test]
    fn default_ticked_respects_initial_fold() {
        let r1 = sample_row(1, "deploy", true);
        let r2 = sample_row(2, "", true);
        let r3 = sample_row(3, "ssh", false);
        assert!(default_ticked(&r1));
        assert!(!default_ticked(&r2));
        assert!(!default_ticked(&r3));

        assert!(default_ticked_at(&r1, 0));
        assert!(default_ticked_at(&r1, 1));
        assert!(!default_ticked_at(&r1, 2));
        assert!(!default_ticked_at(&r1, 5));
        assert!(!default_ticked_at(&r2, 0));
        assert!(!default_ticked_at(&r3, 0));

        let rows = vec![r1, r2, r3];
        let ticked = vec![true, false, true];
        assert_eq!(selected_request_ids(&rows, &ticked), vec![1, 3]);
    }

    #[test]
    fn display_session_handles_empty() {
        assert_eq!(display_session(""), "no session");
        assert_eq!(display_session("deploy"), "deploy");
    }
}

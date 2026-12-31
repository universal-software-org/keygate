use std::io::Cursor;

use keygate_wire::ui::{
    ClickChoice, FromUi, MAX_BATCH, MAX_COMMAND, MAX_FROM_UI, MAX_NAME, MAX_ROWS, MAX_TO_UI, MainPage, MainUiEvent,
    PromptRow, ToUi, VERSION, read_from_ui, read_to_ui, write_from_ui, write_to_ui,
};
use keygate_wire::{WireError, frame};

fn sample_row(id: u64) -> PromptRow {
    PromptRow {
        request_id: id,
        session: "prod-ssh".to_string(),
        server: "web-01.example.com".to_string(),
        key: "id_ed25519".to_string(),
        command: "ssh web-01 uname -a".to_string(),
        left_ms: 29_500,
        window_secs: 600,
        shared: id.is_multiple_of(2),
        known_server: !id.is_multiple_of(3),
    }
}

fn roundtrip_to_ui(msg: &ToUi) {
    let encoded = msg.encode().expect("encode ToUi");
    let mut cursor = Cursor::new(&encoded);
    let decoded = read_to_ui(&mut cursor).expect("read_to_ui").expect("some frame");
    assert_eq!(&decoded, msg);
    assert_eq!(cursor.position() as usize, encoded.len());

    // Also test direct decode on payload without length prefix.
    let decoded_payload = ToUi::decode(&encoded[4..]).expect("decode payload");
    assert_eq!(&decoded_payload, msg);

    // Also test write_to_ui helper.
    let mut buf = Vec::new();
    write_to_ui(&mut buf, msg).expect("write_to_ui");
    assert_eq!(buf, encoded);
}

fn roundtrip_from_ui(msg: &FromUi) {
    let encoded = msg.encode().expect("encode FromUi");
    let mut cursor = Cursor::new(&encoded);
    let decoded = read_from_ui(&mut cursor).expect("read_from_ui").expect("some frame");
    assert_eq!(&decoded, msg);
    assert_eq!(cursor.position() as usize, encoded.len());

    let decoded_payload = FromUi::decode(&encoded[4..]).expect("decode payload");
    assert_eq!(&decoded_payload, msg);

    let mut buf = Vec::new();
    write_from_ui(&mut buf, msg).expect("write_from_ui");
    assert_eq!(buf, encoded);
}

#[test]
fn to_ui_roundtrip_all_variants() {
    roundtrip_to_ui(&ToUi::SyncPrompt {
        session_id: 7,
        layout_gen: 42,
        deaf_ms: 500,
        locked: false,
        rows: vec![sample_row(1), sample_row(2)],
    });
    roundtrip_to_ui(&ToUi::SyncPrompt {
        session_id: 1,
        layout_gen: 1,
        deaf_ms: 0,
        locked: true,
        rows: vec![],
    });
    roundtrip_to_ui(&ToUi::HidePrompt { session_id: 99, layout_gen: 100 });
    for page in [
        MainPage::Locked,
        MainPage::Allowed,
        MainPage::History,
        MainPage::Keys,
        MainPage::Phone,
        MainPage::About,
    ] {
        roundtrip_to_ui(&ToUi::ShowMain { session_id: 3, page });
    }
    roundtrip_to_ui(&ToUi::HideMain { session_id: 4 });
    roundtrip_to_ui(&ToUi::Quit { session_id: 5 });
}

#[test]
fn from_ui_roundtrip_all_variants() {
    roundtrip_from_ui(&FromUi::Visible { session_id: 1, layout_gen: 2 });
    for choice in [
        ClickChoice::Once,
        ClickChoice::Window(300),
        ClickChoice::Deny,
        ClickChoice::DenyAll,
        ClickChoice::ApproveTicked(vec![10, 20, 30]),
    ] {
        roundtrip_from_ui(&FromUi::Click { session_id: 1, request_id: 10, layout_gen: 5, choice });
    }
    for event in [
        MainUiEvent::Closed,
        MainUiEvent::SelectPage(MainPage::Locked),
        MainUiEvent::SelectPage(MainPage::Allowed),
        MainUiEvent::SelectPage(MainPage::History),
        MainUiEvent::SelectPage(MainPage::Keys),
        MainUiEvent::SelectPage(MainPage::Phone),
        MainUiEvent::SelectPage(MainPage::About),
        MainUiEvent::Unlock,
        MainUiEvent::LockNow,
    ] {
        roundtrip_from_ui(&FromUi::MainEvent { session_id: 9, event });
    }
}

#[test]
fn read_eof_returns_none() {
    let mut empty = Cursor::new(Vec::<u8>::new());
    assert_eq!(read_to_ui(&mut empty), Ok(None));
    assert_eq!(read_from_ui(&mut empty), Ok(None));
}

#[test]
fn rejects_wrong_version() {
    let msg = ToUi::Quit { session_id: 1 };
    let mut payload = msg.encode().unwrap()[4..].to_vec();
    payload[0] = VERSION + 1;
    assert_eq!(ToUi::decode(&payload), Err(WireError::Version));

    let fmsg = FromUi::Visible { session_id: 1, layout_gen: 1 };
    let mut fpayload = fmsg.encode().unwrap()[4..].to_vec();
    fpayload[0] = VERSION.wrapping_sub(1);
    assert_eq!(FromUi::decode(&fpayload), Err(WireError::Version));
}

#[test]
fn rejects_trailing_bytes_and_truncation() {
    let msg = ToUi::HidePrompt { session_id: 1, layout_gen: 2 };
    let payload = msg.encode().unwrap()[4..].to_vec();
    let mut with_extra = payload.clone();
    with_extra.push(0);
    assert_eq!(ToUi::decode(&with_extra), Err(WireError::Format));
    assert_eq!(ToUi::decode(&payload[..payload.len() - 1]), Err(WireError::Format));

    let fmsg = FromUi::Visible { session_id: 1, layout_gen: 2 };
    let fpayload = fmsg.encode().unwrap()[4..].to_vec();
    let mut fextra = fpayload.clone();
    fextra.push(1);
    assert_eq!(FromUi::decode(&fextra), Err(WireError::Format));
    assert_eq!(FromUi::decode(&fpayload[..fpayload.len() - 1]), Err(WireError::Format));
}

#[test]
fn rejects_invalid_tags_and_booleans() {
    assert_eq!(ToUi::decode(&[VERSION, 99]), Err(WireError::Format));
    assert_eq!(FromUi::decode(&[VERSION, 99]), Err(WireError::Format));

    // Invalid MainPage tag in ShowMain
    let mut bad_page = ToUi::ShowMain { session_id: 1, page: MainPage::Allowed }.encode().unwrap()[4..].to_vec();
    *bad_page.last_mut().unwrap() = 200;
    assert_eq!(ToUi::decode(&bad_page), Err(WireError::Format));

    // Invalid bool in SyncPrompt locked field
    let mut bad_bool = ToUi::SyncPrompt {
        session_id: 1,
        layout_gen: 1,
        deaf_ms: 500,
        locked: false,
        rows: vec![],
    }
    .encode()
    .unwrap()[4..]
        .to_vec();
    // [version(1), kind(1), session(8), gen(8), deaf(4), locked(1), count(4)]
    bad_bool[22] = 2;
    assert_eq!(ToUi::decode(&bad_bool), Err(WireError::Format));

    // Invalid ClickChoice tag
    let mut bad_choice = FromUi::Click {
        session_id: 1,
        request_id: 1,
        layout_gen: 1,
        choice: ClickChoice::Once,
    }
    .encode()
    .unwrap()[4..]
        .to_vec();
    *bad_choice.last_mut().unwrap() = 77;
    assert_eq!(FromUi::decode(&bad_choice), Err(WireError::Format));

    // Invalid MainUiEvent tag
    let mut bad_event = FromUi::MainEvent { session_id: 1, event: MainUiEvent::Closed }.encode().unwrap()[4..].to_vec();
    *bad_event.last_mut().unwrap() = 88;
    assert_eq!(FromUi::decode(&bad_event), Err(WireError::Format));
}

#[test]
fn rejects_invalid_utf8() {
    let mut row = sample_row(1);
    row.session = "abc".to_string();
    let mut payload = ToUi::SyncPrompt {
        session_id: 1,
        layout_gen: 1,
        deaf_ms: 500,
        locked: false,
        rows: vec![row],
    }
    .encode()
    .unwrap()[4..]
        .to_vec();
    // Replace 'a' in "abc" with invalid UTF-8 byte 0xFF.
    let pos = payload.windows(3).position(|w| w == b"abc").expect("session bytes");
    payload[pos] = 0xFF;
    assert_eq!(ToUi::decode(&payload), Err(WireError::Format));
}

#[test]
fn rejects_over_limit_lengths_and_counts() {
    // Too many rows
    let rows: Vec<PromptRow> = (0..=MAX_ROWS as u64).map(sample_row).collect();
    assert_eq!(
        ToUi::SyncPrompt { session_id: 1, layout_gen: 1, deaf_ms: 500, locked: false, rows }.encode(),
        Err(WireError::TooLarge)
    );

    // Over-limit name
    let mut bad_name = sample_row(1);
    bad_name.server = "x".repeat(MAX_NAME + 1);
    assert_eq!(
        ToUi::SyncPrompt { session_id: 1, layout_gen: 1, deaf_ms: 500, locked: false, rows: vec![bad_name] }.encode(),
        Err(WireError::TooLarge)
    );

    // Over-limit command
    let mut bad_cmd = sample_row(1);
    bad_cmd.command = "c".repeat(MAX_COMMAND + 1);
    assert_eq!(
        ToUi::SyncPrompt { session_id: 1, layout_gen: 1, deaf_ms: 500, locked: false, rows: vec![bad_cmd] }.encode(),
        Err(WireError::TooLarge)
    );

    // Over-limit ApproveTicked batch
    let too_many_ids: Vec<u64> = (0..=MAX_BATCH as u64).collect();
    assert_eq!(
        FromUi::Click {
            session_id: 1,
            request_id: 1,
            layout_gen: 1,
            choice: ClickChoice::ApproveTicked(too_many_ids),
        }
        .encode(),
        Err(WireError::TooLarge)
    );

    // Frame length over MAX_TO_UI / MAX_FROM_UI rejected before allocating payload.
    let big_to_ui = (MAX_TO_UI as u32 + 1).to_be_bytes();
    assert_eq!(read_to_ui(&mut Cursor::new(&big_to_ui)), Err(WireError::TooLarge));

    let big_from_ui = (MAX_FROM_UI as u32 + 1).to_be_bytes();
    assert_eq!(read_from_ui(&mut Cursor::new(&big_from_ui)), Err(WireError::TooLarge));

    // Decoder rejects declared row count > MAX_ROWS before reading rows.
    let mut payload = vec![VERSION, 1];
    payload.extend_from_slice(&1u64.to_be_bytes());
    payload.extend_from_slice(&1u64.to_be_bytes());
    payload.extend_from_slice(&500u32.to_be_bytes());
    payload.push(0);
    payload.extend_from_slice(&(MAX_ROWS as u32 + 1).to_be_bytes());
    assert_eq!(ToUi::decode(&payload), Err(WireError::TooLarge));
    let framed = frame(&payload);
    assert_eq!(read_to_ui(&mut Cursor::new(&framed)), Err(WireError::TooLarge));
}

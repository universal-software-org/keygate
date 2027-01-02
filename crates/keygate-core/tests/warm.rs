mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeSet;
use std::time::Duration;

use keygate_core::approval;
use keygate_core::machine::{Action, Approval, Event, KeyPolicy, Machine, Phone, VaultTime, WARM_TIMEOUT, WindowTime};
use keygate_core::proof;
use world::{Kind, WALL, key_id, phone, phone_signs, pinned, policies, request, secs, tag};

fn warm_phone(n: u8) -> Phone {
    Phone { allow_warm: true, ..phone(n) }
}

fn setup(locked: bool) -> (Machine, Duration) {
    let t0 = secs(100);
    let m = Machine::new(policies(), t0, locked).paired(warm_phone(1));
    (m, t0)
}

#[test]
fn hello_arms_warm_soft_lock_rotates_epoch_and_phone_reunlocks_while_screen_locked() {
    let (mut m, t0) = setup(false);
    assert!(m.warm().is_none());

    let offered: BTreeSet<_> = [key_id(0)].into();
    m.handle(t0, Event::VaultUnlocked { keys: offered.clone(), time: VaultTime::Hour });
    let warm = m.warm().expect("warm armed after PC Hello");
    assert_eq!(warm.until, t0 + WARM_TIMEOUT);
    assert_eq!(warm.keys, offered);
    let ep1 = warm.epoch;
    assert!(ep1 >= 1);

    // Lock screen, then soft-lock vault ("Lock now" from phone or expiry).
    m.handle(t0 + secs(10), Event::Lock);
    let actions = m.handle(t0 + secs(20), Event::LockVault);
    assert!(actions.contains(&Action::WipeVault));
    assert!(!actions.contains(&Action::WipeWarm));
    assert!(m.vault().is_none());

    // Epoch rotated on soft lock; replaying ep1 is ignored.
    let warm_after_lock = m.warm().expect("warm stays armed on soft lock");
    assert_eq!(warm_after_lock.until, t0 + WARM_TIMEOUT);
    assert_ne!(warm_after_lock.epoch, ep1);
    let ep2 = warm_after_lock.epoch;

    m.handle(t0 + secs(30), Event::PhoneVaultUnlocked { epoch: ep1, time: VaultTime::Hours4 });
    assert!(m.vault().is_none(), "stale epoch must not unlock");

    // Valid phone unlock succeeds even with screen locked, rotates epoch, never extends warm deadline.
    let t_unlock = t0 + secs(40);
    let actions = m.handle(t_unlock, Event::PhoneVaultUnlocked { epoch: ep2, time: VaultTime::Hours4 });
    assert!(!actions.iter().any(|a| matches!(a, Action::Sign { .. })));
    let v = m.vault().expect("vault unlocked from phone");
    assert_eq!(v.until, t_unlock + VaultTime::Hours4.duration());
    assert_eq!(v.keys, offered);
    let warm_after = m.warm().expect("warm re-armed");
    assert_eq!(warm_after.until, t0 + WARM_TIMEOUT);
    assert_ne!(warm_after.epoch, ep2);
}

#[test]
fn phone_unlock_caps_vault_at_warm_deadline_and_refresh_keeps_windows() {
    let (mut m, t0) = setup(false);
    let offered: BTreeSet<_> = [key_id(0)].into();
    m.handle(t0, Event::VaultUnlocked { keys: offered, time: VaultTime::Hour });

    // Open a window via phone approval.
    let req = request(0, 0, Kind::Login, 1);
    let p = proof::verify(&tag(0, 1, WALL), WALL).unwrap();
    let (id, _) = m.arrive(t0 + secs(1), WALL, req, Some(p), [9; 32]);
    m.handle(t0 + secs(1), Event::ServeNext);
    let pr = m.phone_request(id).unwrap();
    let sig = phone_signs(1, &pr, Some(WindowTime::Hours4));
    let app = approval::verify(&phone(1).key, &pr, Some(WindowTime::Hours4), &sig).unwrap();
    let actions = m.handle(t0 + secs(2), Event::PhoneApproval { row: id, approval: app });
    assert!(actions.iter().any(|a| matches!(a, Action::Sign { how: Approval::PhoneNewWindow, .. })));
    assert_eq!(m.windows().len(), 1);

    // Phone refresh while vault is open: keeps open window.
    let t_ref = t0 + secs(1800);
    let ep = m.warm().unwrap().epoch;
    m.handle(t_ref, Event::PhoneVaultUnlocked { epoch: ep, time: VaultTime::Hours8 });
    assert_eq!(m.windows().len(), 1, "phone refresh must keep open windows");
    assert_eq!(m.vault().unwrap().until, t_ref + VaultTime::Hours8.duration());

    // Near warm deadline (1h left): vault expiry rotated the epoch so stale ep2 is rejected;
    // fresh ep3 succeeds and caps vault at warm.until.
    let near_end = t0 + WARM_TIMEOUT - secs(3600);
    let ep2 = m.warm().unwrap().epoch;
    m.handle(near_end, Event::PhoneVaultUnlocked { epoch: ep2, time: VaultTime::Hours20 });
    assert!(m.vault().is_none(), "epoch rotated on vault expiry must reject pre-expiry epoch");
    let ep3 = m.warm().unwrap().epoch;
    assert_ne!(ep3, ep2);
    m.handle(near_end, Event::PhoneVaultUnlocked { epoch: ep3, time: VaultTime::Hours20 });
    assert_eq!(m.vault().unwrap().until, t0 + WARM_TIMEOUT);
    assert_eq!(m.warm().unwrap().until, t0 + WARM_TIMEOUT);
}

#[test]
fn locked_screen_and_vault_holds_row_while_warm_armed_and_requires_second_touch() {
    let (mut m, t0) = setup(false);
    let offered: BTreeSet<_> = [key_id(0)].into();
    m.handle(t0, Event::VaultUnlocked { keys: offered, time: VaultTime::Hour });
    m.handle(t0 + secs(5), Event::Lock);
    m.handle(t0 + secs(6), Event::LockVault);

    // Request arrives while both screen and vault are locked, warm is armed.
    let t_req = t0 + secs(10);
    let (id, _) = m.arrive(t_req, WALL, request(0, 0, Kind::Login, 2), None, [7; 32]);
    let actions = m.handle(t_req, Event::ServeNext);
    assert!(actions.contains(&Action::AskUnlock));
    assert!(!actions.iter().any(|a| matches!(a, Action::Refuse(_))));
    let row = m.rows().next().expect("row held waiting for warm unlock");
    assert!(!row.pc && !row.phone && row.unlock_wait);

    // Phone unlocks vault -> row moves to phone (AskPhone), NOT signed yet!
    let ep = m.warm().unwrap().epoch;
    let actions = m.handle(t_req + secs(5), Event::PhoneVaultUnlocked { epoch: ep, time: VaultTime::Hour });
    assert!(actions.iter().any(|a| matches!(a, Action::AskPhone(r) if r.id == id)));
    assert!(!actions.iter().any(|a| matches!(a, Action::Sign { .. })));
    let row = m.rows().next().unwrap();
    assert!(row.phone && !row.unlock_wait);

    // Second touch (PhoneApproval) signs it.
    let pr = m.phone_request(id).unwrap();
    let sig = phone_signs(1, &pr, None);
    let app = approval::verify(&phone(1).key, &pr, None, &sig).unwrap();
    let actions = m.handle(t_req + secs(10), Event::PhoneApproval { row: id, approval: app });
    assert!(actions.iter().any(|a| matches!(a, Action::Sign { id: sid, how: Approval::PhoneOnce, .. } if *sid == id)));
}

#[test]
fn edited_key_stays_in_warm_with_rotated_epoch_and_removed_key_is_dropped() {
    let (mut m, t0) = setup(false);
    let offered: BTreeSet<_> = [key_id(0)].into();
    m.handle(t0, Event::VaultUnlocked { keys: offered, time: VaultTime::Hour });
    let ep0 = m.warm().unwrap().epoch;

    let updated = KeyPolicy { pinned: pinned(0), time: WindowTime::Hours4, end_on_lock: false, shared: false };
    m.handle(t0 + secs(5), Event::SetKey { key: key_id(0), policy: Some(updated) });
    assert!(m.warm().unwrap().keys.contains(&key_id(0)));
    assert_ne!(m.warm().unwrap().epoch, ep0, "warm epoch must rotate on edit");

    // Soft lock, then phone unlock -> edited key remains available in vault.keys.
    m.handle(t0 + secs(10), Event::LockVault);
    let ep1 = m.warm().unwrap().epoch;
    m.handle(t0 + secs(15), Event::PhoneVaultUnlocked { epoch: ep1, time: VaultTime::Hour });
    assert!(m.vault().unwrap().keys.contains(&key_id(0)));

    // Removing a key drops it from both vault and warm and rotates epoch; it must NOT reappear after soft lock + phone unlock.
    let ep2 = m.warm().unwrap().epoch;
    m.handle(t0 + secs(20), Event::SetKey { key: key_id(0), policy: None });
    assert!(!m.vault().unwrap().keys.contains(&key_id(0)));
    assert!(!m.warm().unwrap().keys.contains(&key_id(0)));
    assert_ne!(m.warm().unwrap().epoch, ep2, "warm epoch must rotate on remove");
    m.handle(t0 + secs(25), Event::LockVault);
    let ep3 = m.warm().unwrap().epoch;
    m.handle(t0 + secs(30), Event::PhoneVaultUnlocked { epoch: ep3, time: VaultTime::Hour });
    assert!(!m.vault().unwrap().keys.contains(&key_id(0)));
}

#[test]
fn hard_lock_disable_unpair_and_expiry_wipe_warm_and_refuse_unlock_wait_rows() {
    // 1. HardLockVault wipes warm and refuses unlock_wait row.
    let (mut m, t0) = setup(false);
    m.handle(t0, Event::VaultUnlocked { keys: [key_id(0)].into(), time: VaultTime::Hour });
    let actions = m.handle(t0 + secs(5), Event::HardLockVault);
    assert!(actions.contains(&Action::WipeVault));
    assert!(actions.contains(&Action::WipeWarm));
    assert!(m.warm().is_none());

    // Now screen locked + vault locked + no warm -> request refused immediately.
    m.handle(t0 + secs(6), Event::Lock);
    let (id, _) = m.arrive(t0 + secs(7), WALL, request(0, 0, Kind::Login, 3), None, [3; 32]);
    let actions = m.handle(t0 + secs(7), Event::ServeNext);
    assert!(actions.contains(&Action::Refuse(id)));
    assert!(actions.contains(&Action::RefusedLocked(key_id(0))));

    // 2. DisablePhoneUnlock wipes warm without locking an open vault.
    let (mut m, t0) = setup(false);
    m.handle(t0, Event::VaultUnlocked { keys: [key_id(0)].into(), time: VaultTime::Hour });
    let actions = m.handle(t0 + secs(5), Event::DisablePhoneUnlock);
    assert!(actions.contains(&Action::WipeWarm));
    assert!(m.vault().is_some(), "disabling phone unlock keeps open vault");
    assert!(m.warm().is_none());
    assert!(!m.phone().unwrap().allow_warm);

    // 3. Warm 72h expiry wipes warm and refuses unlock_wait row on locked screen.
    let (mut m, t0) = setup(false);
    m.handle(t0, Event::VaultUnlocked { keys: [key_id(0)].into(), time: VaultTime::Hour });
    m.handle(t0 + secs(5), Event::Lock);
    m.handle(t0 + secs(6), Event::LockVault);
    let t_before_exp = t0 + WARM_TIMEOUT - secs(10);
    let (id, _) = m.arrive(t_before_exp, WALL, request(0, 0, Kind::Login, 4), None, [4; 32]);
    m.handle(t_before_exp, Event::ServeNext);
    assert_eq!(m.rows().count(), 1);
    let actions = m.handle(t0 + WARM_TIMEOUT, Event::Tick);
    assert!(actions.contains(&Action::WipeWarm));
    assert!(actions.contains(&Action::Refuse(id)));
    assert!(m.warm().is_none());
}

//! A moved profile whose identity key or history key the shared group lost
//! (`copy_again`, the step `look_with`): a keychain keeps what it is told later than a
//! file system that was told to wait, so a phone that lost its power just
//! after a move may come back with the folders moved and the last copied
//! keys gone again.

use super::*;

fn lose(keys: &MapKeys, items: &[Item]) {
    for item in items {
        keys.items
            .borrow_mut()
            .remove(&(SHARED.into(), item.service.into(), item.account.clone()));
    }
}

fn of(items: &[Item], kind: Kind) -> &Item {
    items.iter().find(|i| i.kind == kind).unwrap()
}

/// The moved profile's node ran on it: its folder is not as it came.
fn used(lab: &Lab) {
    std::fs::write(lab.to.join("raven-node.log"), b"started").unwrap();
}

fn look(lab: &Lab, keys: &MapKeys) -> Result<Report, MoveError> {
    look_with(&lab.from, &lab.to, SHARED, keys)
}

fn moved_now(lab: &Lab, keys: &MapKeys) -> Vec<Item> {
    let items = moved(lab, keys);
    keys.reset();
    items
}

/// A move copies the identity key last: wherever it stops, and whatever
/// tail of its copies a keychain loses, the shared group has the identity
/// key only when it has every other copy too.
#[test]
fn a_move_copies_the_identity_key_last() {
    for stop in 1..=4 {
        let lab = lab();
        let keys = MapKeys::default();
        let items = profile(&lab, &keys);
        keys.fail_at.set(stop);
        assert!(matches!(
            move_with(&lab.from, &lab.to, SHARED, &keys),
            Err(MoveError::Stopped(_))
        ));
        assert_eq!(keys.in_group(SHARED).len(), stop - 1, "stop {stop}");
        assert_eq!(
            keys.value(SHARED, of(&items, Kind::Identity)),
            None,
            "stop {stop}"
        );
    }
}

/// The copies lost, and the moved profile never used (its node does not
/// start without its identity key): every key is copied again from the
/// app's own group, which has each as it was moved, the identity key last.
/// Nothing else changes, and the move can be undone as one never used.
#[test]
fn a_moved_profile_never_used_gets_every_lost_key_again() {
    // All of them lost, or the last three (the first one copied was kept).
    for kept_first in [false, true] {
        let lab = lab();
        let keys = MapKeys::default();
        let items = moved_now(&lab, &keys);
        let own = keys.in_group(OWN);
        let all = listing_of(&lab.root);
        let lost: Vec<Item> = items
            .iter()
            .filter(|i| !(kept_first && i.kind == Kind::HistKey))
            .cloned()
            .collect();
        lose(&keys, &lost);
        // Stopped at the last copy: the identity key is still to come.
        keys.fail_at.set(lost.len());
        assert!(matches!(look(&lab, &keys), Err(MoveError::Stopped(_))));
        assert_eq!(keys.in_group(SHARED).len(), 3);
        assert_eq!(keys.value(SHARED, of(&items, Kind::Identity)), None);
        keys.reset();
        let report = look(&lab, &keys).unwrap();
        assert_eq!(
            (report.stage, report.files, report.copied, report.removed),
            (Stage::Moved, 0, 1, 0)
        );
        assert_eq!(keys.in_group(SHARED), own);
        assert_eq!(keys.in_group(OWN), own);
        let now: Vec<PathBuf> = listing_of(&lab.root)
            .into_iter()
            .filter(|p| all.contains(p) || !p.to_string_lossy().ends_with(".lock"))
            .collect();
        assert_eq!(now, all);
        // Again: nothing to do.
        assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Moved));
        let report = undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        assert_eq!(report.stage, Stage::Before);
        assert_eq!(keys.in_group(OWN), own);
        assert!(keys.in_group(SHARED).is_empty() && lab.from.is_dir());
    }
}

/// The copies lost, and the moved profile used since (its folder is not as
/// it came): only the history key and then the identity key are copied
/// again. A conversation's state and the prekey state are not brought back
/// (an older state is worse for them than none).
#[test]
fn a_moved_profile_that_was_used_gets_its_two_fixed_keys_only() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved_now(&lab, &keys);
    let own = keys.in_group(OWN);
    used(&lab);
    lose(&keys, &items);
    // Stopped at the second copy: the history key is there, the identity
    // key (without which its node does not start) is not.
    keys.fail_at.set(2);
    assert!(matches!(look(&lab, &keys), Err(MoveError::Stopped(_))));
    assert_eq!(
        keys.value(SHARED, of(&items, Kind::HistKey)),
        keys.value(OWN, of(&items, Kind::HistKey))
    );
    assert_eq!(keys.in_group(SHARED).len(), 1);
    keys.reset();
    let report = look(&lab, &keys).unwrap();
    assert_eq!((report.stage, report.copied), (Stage::Moved, 1));
    assert_eq!(keys.in_group(SHARED).len(), 2);
    for item in &items {
        let there = keys.value(SHARED, item);
        if matches!(item.kind, Kind::Identity | Kind::HistKey) {
            assert_eq!(there, keys.value(OWN, item), "{:?}", item.kind);
        } else {
            assert_eq!(there, None, "{:?}", item.kind);
        }
    }
    assert_eq!(keys.in_group(OWN), own);
}

/// Where the shared group has both fixed keys, nothing is brought back:
/// what else it lacks, the profile's node took away itself, and no key the
/// shared group has is touched. With the identity key there and the history
/// key gone, only the history key comes back, used or not (a node that
/// cannot see the app's own group could make a new one otherwise). A move
/// run on a moved profile does nothing of this: the look is its own step.
#[test]
fn with_its_two_fixed_keys_in_the_group_nothing_is_brought_back() {
    for was_used in [false, true] {
        let lab = lab();
        let keys = MapKeys::default();
        let items = moved_now(&lab, &keys);
        if was_used {
            used(&lab);
        }
        let hist = of(&items, Kind::HistKey);
        lose(
            &keys,
            &[
                of(&items, Kind::Session).clone(),
                of(&items, Kind::Prekey).clone(),
            ],
        );
        keys.put(SHARED, hist, &[0x44u8; 32]);
        let shared = keys.in_group(SHARED);
        assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Moved));
        assert_eq!(keys.in_group(SHARED), shared);
        // The history key gone: it alone comes back, as it was moved.
        lose(&keys, std::slice::from_ref(hist));
        assert_eq!(
            move_with(&lab.from, &lab.to, SHARED, &keys).unwrap(),
            Report::at(Stage::Moved)
        );
        assert_eq!(keys.in_group(SHARED).len(), 1);
        let report = look(&lab, &keys).unwrap();
        assert_eq!((report.stage, report.copied), (Stage::Moved, 1));
        assert_eq!(keys.value(SHARED, hist), keys.value(OWN, hist));
        assert_eq!(keys.in_group(SHARED).len(), 2);
        // A fixed key in two groups of the app's own is no key to copy.
        let identity = of(&items, Kind::Identity);
        lose(&keys, std::slice::from_ref(identity));
        keys.put("other.app.test", identity, &[0x77u8; 32]);
        assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Moved));
        assert_eq!(keys.value(SHARED, identity), None);
    }
}

/// With a Raven passphrase set on the moved profile, its keys are in its
/// vault: none is put into the keychain again. A damaged kept key is no key
/// to copy. And a key that reads back otherwise does not stay in the shared
/// group.
#[test]
fn nothing_is_copied_for_a_vault_from_a_damaged_key_or_left_garbled() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved_now(&lab, &keys);
    used(&lab);
    let identity = of(&items, Kind::Identity);
    let seed = keys.value(OWN, identity).unwrap();
    lose(&keys, &items);
    keys.put(OWN, identity, &[0x11u8; 31]);
    let report = look(&lab, &keys).unwrap();
    assert_eq!(report.copied, 1);
    assert_eq!(keys.value(SHARED, identity), None);
    keys.put(OWN, identity, &seed);

    keys.garbles_shared.set(true);
    match look(&lab, &keys) {
        Err(MoveError::Stopped(why)) => assert!(why.contains("read back"), "{why}"),
        other => panic!("not stopped: {other:?}"),
    }
    assert_eq!(keys.value(SHARED, identity), None);
    keys.garbles_shared.set(false);

    let backend = crate::identity_store::IdentityStoreBackend::PassphraseVault;
    std::fs::write(
        lab.to.join("identity.backend"),
        format!("{}\n", backend.as_str()),
    )
    .unwrap();
    lose(&keys, &items);
    assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Moved));
    assert!(keys.in_group(SHARED).is_empty());
}

/// A move that stopped between its renames, with its keys' copies lost
/// meanwhile: run again it ends and looks. The move is done even where the
/// look does not go; a later look takes it again.
#[test]
fn a_move_that_goes_on_looks_at_its_keys_again() {
    for fails in [false, true] {
        let lab = lab();
        let keys = MapKeys::default();
        let items = moved_now(&lab, &keys);
        let own = keys.in_group(OWN);
        std::fs::rename(&lab.to, &lab.moving).unwrap();
        assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Halfway);
        lose(&keys, &items);
        if fails {
            keys.fail_at.set(1);
        }
        let report = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        assert_eq!(
            (report.stage, report.copied),
            (Stage::Moved, if fails { 0 } else { 4 }),
            "fails {fails}"
        );
        assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Moved);
        keys.reset();
        let again = look(&lab, &keys).unwrap();
        assert_eq!(again.copied, if fails { 4 } else { 0 }, "fails {fails}");
        assert_eq!(keys.in_group(SHARED), own, "fails {fails}");
    }
}

/// A finish looks first: where the shared group lost a fixed key, it is
/// copied there again, and that run removes nothing (a later one does). A
/// copy that does not go stops the finish. A finished move, and one a way
/// back began on, are looked at too, by the two fixed keys only: there is
/// no kept folder to say that the other keys are as they were moved.
#[test]
fn a_finish_looks_before_it_removes_the_keys_outside_the_group() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved_now(&lab, &keys);
    let own = keys.in_group(OWN);
    used(&lab);
    lose(&keys, &items);
    keys.fail_at.set(1);
    assert!(matches!(
        finish_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Stopped(_))
    ));
    assert_eq!(keys.in_group(OWN), own);
    assert!(exists(&lab.kept));
    keys.reset();
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Moved, 2, 0)
    );
    assert_eq!(keys.in_group(OWN), own);
    assert!(exists(&lab.kept));
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Finished, 0, 4)
    );
    assert!(keys.in_group(OWN).is_empty() && !exists(&lab.kept));
    let identity = of(&items, Kind::Identity);
    let seed = keys.value(SHARED, identity).unwrap();
    assert_eq!(keys.in_group(SHARED).len(), 2);

    // Finished, and the keychain gives back what it had before its last
    // changes: every key outside the group again, and none in it. Only the
    // two fixed keys are copied, by a look or by a finish.
    lose(&keys, &items);
    for item in &items {
        keys.put(OWN, item, &[0x21u8; 32]);
    }
    keys.put(OWN, identity, &seed);
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Finished, 2, 0)
    );
    assert_eq!(keys.value(SHARED, identity), Some(seed.to_vec()));
    assert_eq!(keys.in_group(SHARED).len(), 2);
    assert_eq!(keys.in_group(OWN).len(), 4);
    assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Finished));
    // And the finish after it removes the copies outside again.
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Finished, 0, 4)
    );
    assert!(keys.in_group(OWN).is_empty());

    // A way back that began (its copies of the keys outside the group),
    // then the loss: the look copies the two fixed keys again.
    let hist = of(&items, Kind::HistKey);
    let history = keys.value(SHARED, hist).unwrap();
    keys.reset();
    keys.fail_at.set(2);
    assert!(matches!(
        back_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Stopped(_))
    ));
    keys.reset();
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::BackBegun);
    keys.put(OWN, hist, &history);
    lose(&keys, &items);
    let report = look(&lab, &keys).unwrap();
    assert_eq!((report.stage, report.copied), (Stage::BackBegun, 2));
    assert_eq!(keys.value(SHARED, identity), Some(seed.to_vec()));
    assert_eq!(keys.value(SHARED, hist), Some(history.to_vec()));
    assert_eq!(keys.in_group(SHARED).len(), 2);
}

/// A copy that cannot be read back is not left in the shared group, where
/// the identity key is gone (no node runs there); with the identity key
/// there, a history key that was added stays (a running node may have taken
/// it for its own), and the look says that the read did not go.
#[test]
fn a_copy_that_cannot_be_read_back_goes_unless_a_node_may_have_taken_it() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved_now(&lab, &keys);
    let (identity, hist) = (of(&items, Kind::Identity), of(&items, Kind::HistKey));
    lose(&keys, std::slice::from_ref(hist));
    keys.unreadable_shared.set(true);
    assert!(matches!(look(&lab, &keys), Err(MoveError::Stopped(_))));
    keys.unreadable_shared.set(false);
    assert_eq!(keys.value(SHARED, hist), keys.value(OWN, hist));
    assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Moved));

    lose(&keys, &[identity.clone(), hist.clone()]);
    used(&lab);
    keys.unreadable_shared.set(true);
    assert!(matches!(look(&lab, &keys), Err(MoveError::Stopped(_))));
    keys.unreadable_shared.set(false);
    assert_eq!(keys.value(SHARED, hist), None);
    assert_eq!(keys.value(SHARED, identity), None);
    assert_eq!(look(&lab, &keys).unwrap().copied, 2);

    // A finish that finds the history key alone gone copies it, and
    // removes nothing in that run.
    lose(&keys, std::slice::from_ref(hist));
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Moved, 1, 0)
    );
    assert_eq!(keys.value(SHARED, hist), keys.value(OWN, hist));
    assert!(exists(&lab.kept));
}

/// A moved folder that cannot be compared with the kept one counts as
/// changed: the two fixed keys still come back, and the look does not stop
/// on it.
#[test]
fn a_folder_that_cannot_be_compared_counts_as_used() {
    // SAFETY: no arguments, no state.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved_now(&lab, &keys);
    lose(&keys, &items);
    let file = lab.to.join("contacts.sqlite");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    let report = look(&lab, &keys).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!((report.stage, report.copied), (Stage::Moved, 2));
    assert_eq!(keys.value(SHARED, of(&items, Kind::Session)), None);
}

/// A look does nothing where the profile is not in the group's folder, and
/// waits for nobody: while another step (or an op of the profile's node)
/// holds the move's lock it leaves all as it is, at once.
#[test]
fn a_look_changes_nothing_else_and_waits_for_nobody() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    let own = keys.in_group(OWN);
    assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Before));
    assert!(keys.in_group(SHARED).is_empty());
    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    lose(&keys, &items);
    let step = flock(&lab.group_root.join(".raven-profile-move.lock"));
    let began = std::time::Instant::now();
    assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::Moved));
    assert!(began.elapsed() < std::time::Duration::from_secs(1));
    assert!(keys.in_group(SHARED).is_empty());
    drop(step);
    assert_eq!(look(&lab, &keys).unwrap().copied, 4);
    assert_eq!(keys.in_group(SHARED), own);
    // The two places are checked as by every step: named for another old
    // place, the folders would read as a finished move.
    let other_from = lab.home.join("Library/Application Support/Other");
    match look_with(&other_from, &lab.to, SHARED, &keys) {
        Err(MoveError::Refused(why)) => assert!(why.contains("same place"), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
    // On its way back, nothing.
    finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    let first = back_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(first.stage, Stage::BackMoved);
    assert_eq!(look(&lab, &keys).unwrap(), Report::at(Stage::BackMoved));
    assert!(keys.in_group(SHARED).is_empty());
}

/// The whole walk after such a loss with a profile that was used: the look
/// brings the two fixed keys back, the undo is refused (used since it
/// came), a finish and the way back go, and the profile is home with its
/// identity key and its history key.
#[test]
fn a_used_profile_that_lost_its_copies_is_finished_and_taken_back() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved_now(&lab, &keys);
    let own = keys.in_group(OWN);
    used(&lab);
    lose(&keys, &items);
    // Without the look: no undo and no way back (and a finish that did not
    // look would be refused for the identity key the group lacks).
    type Step = fn(&Path, &Path, &str, &dyn Keys) -> Result<Report, MoveError>;
    let steps: [Step; 2] = [undo_with, back_with];
    for run in steps {
        assert!(matches!(
            run(&lab.from, &lab.to, SHARED, &keys),
            Err(MoveError::Refused(_))
        ));
    }
    assert_eq!(look(&lab, &keys).unwrap().copied, 2);
    assert!(matches!(
        undo_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((report.stage, report.removed), (Stage::Finished, 4));
    let first = back_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((first.stage, first.copied), (Stage::BackMoved, 2));
    assert_eq!(
        back_with(&lab.from, &lab.to, SHARED, &keys).unwrap().stage,
        Stage::Before
    );
    assert!(keys.in_group(SHARED).is_empty() && lab.from.is_dir());
    assert_eq!(keys.in_group(OWN).len(), 2);
    for kind in [Kind::Identity, Kind::HistKey] {
        let item = of(&items, kind);
        assert_eq!(
            keys.value(OWN, item).as_ref(),
            own.get(&(item.service.to_owned(), item.account.clone()))
        );
    }
}

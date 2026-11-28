//! The way back (`back_with`): a finished move taken back, on a desktop as
//! the move's own tests are (`super`).

use super::*;

type Step = fn(&Path, &Path, &str, &dyn Keys) -> Result<Report, MoveError>;

/// A profile moved and finished, and then used in the group's folder: a
/// file written there, a conversation's key gone on. Its items.
fn finished(lab: &Lab, keys: &MapKeys) -> Vec<Item> {
    let items = moved(lab, keys);
    finish_with(&lab.from, &lab.to, SHARED, keys).unwrap();
    assert!(keys.in_group(OWN).is_empty());
    std::fs::write(lab.to.join("chat/2026/12.bin"), b"written in the group").unwrap();
    let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
    keys.put(SHARED, session, &[6u8; 90]);
    keys.reset();
    items
}

fn left_out(path: &Path) -> bool {
    let name = path.file_name().unwrap().to_string_lossy();
    name.ends_with(".lock") || name.ends_with("-shm") || name.ends_with("-wal")
}

/// Every folder and file below `dir` by its path from there, a file with
/// its bytes; locks and SQLite's side files are left out.
fn contents(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    listing_of(dir)
        .into_iter()
        .filter(|p| !left_out(p))
        .map(|p| {
            let bytes = p.is_file().then(|| std::fs::read(&p).unwrap());
            (p.strip_prefix(dir).unwrap().to_path_buf(), bytes)
        })
        .collect()
}

/// Everything in the lab's folders but the locks.
fn everything(lab: &Lab) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    contents(&lab.root)
}

/// Nothing of a move or of a way back lies beside the two places.
fn no_leftovers(lab: &Lab) -> bool {
    ![&lab.kept, &lab.moving, &lab.back_kept, &lab.back_moving]
        .into_iter()
        .any(|p| exists(p))
}

fn take(keys: &MapKeys, group: &str, item: &Item) {
    keys.items
        .borrow_mut()
        .remove(&(group.into(), item.service.into(), item.account.clone()));
}

fn back(lab: &Lab, keys: &MapKeys) -> Result<Report, MoveError> {
    back_with(&lab.from, &lab.to, SHARED, keys)
}

fn stage_now(lab: &Lab) -> Stage {
    stage(&lab.from, &lab.to).unwrap()
}

/// The way back to its end: the run that puts the folder into the old place
/// (it says back-moved, and ends), and the later run that removes what is
/// left in the group's folder. Their counts in one report.
fn back_home(lab: &Lab, keys: &MapKeys) -> Result<Report, MoveError> {
    let was = stage_now(lab);
    let mut report = back(lab, keys)?;
    // The run that puts the folder into the old place never removes what is
    // left in the group's folder itself.
    if !matches!(was, Stage::BackMoved | Stage::Before) {
        assert_eq!(report.stage, Stage::BackMoved, "from {was:?}");
    }
    if report.stage == Stage::BackMoved {
        assert_eq!(stage_now(lab), Stage::BackMoved);
        assert!(lab.from.is_dir() && lab.back_kept.is_dir() && !exists(&lab.to));
        let last = back(lab, keys)?;
        assert_eq!((last.files, last.one_step), (0, false));
        report.stage = last.stage;
        report.copied += last.copied;
        report.already += last.already;
        report.removed += last.removed;
    }
    Ok(report)
}

/// Both ways of the way back's last step: the copy and the mark changing
/// places in one step (where this system has that step), and the mark
/// removed first.
fn each_way(run: impl Fn(bool)) {
    for one_step in [true, false] {
        no_swap_for_test(!one_step);
        run(one_step);
    }
    no_swap_for_test(false);
}

/// A way back stopped at the first key to leave the group: the folder kept
/// in the group's folder, the copy beside the old place, every key in both
/// groups.
fn halfway_back(lab: &Lab, keys: &MapKeys, items: &[Item]) {
    keys.fail_at.set(items.len() + 1);
    assert!(matches!(back(lab, keys), Err(MoveError::Stopped(_))));
    keys.reset();
    assert_eq!(stage_now(lab), Stage::BackHalfway);
}

#[test]
fn a_finished_move_is_taken_back_and_moves_again() {
    each_way(taken_back_and_moved_again);
}

fn taken_back_and_moved_again(one_step: bool) {
    let lab = lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    let identity = crate::identity_store::keychain_item(&lab.to);
    let shared = keys.in_group(SHARED);
    let before = contents(&lab.to);
    assert_eq!(stage_now(&lab), Stage::Finished);

    // The first run ends with the folder in its old place, by the one step
    // where this system has it.
    let report = back(&lab, &keys).unwrap();
    assert_eq!(
        report,
        Report {
            stage: Stage::BackMoved,
            files: 5,
            bytes: 70_000 + 14 + 13 + 20,
            copied: 4,
            already: 0,
            removed: 4,
            one_step: one_step && cfg!(target_os = "macos"),
        }
    );
    assert_eq!(stage_now(&lab), Stage::BackMoved);
    assert!(lab.from.is_dir() && !exists(&lab.to) && lab.back_kept.is_dir());
    assert!(!exists(&lab.back_moving) && !exists(&lab.kept) && !exists(&lab.moving));
    // The profile as the group's folder had it, with what was written there.
    assert_eq!(contents(&lab.from), before);
    // Every key in the app's own group, as the shared one had it, and in no
    // other group any more: the profile may be opened where it is.
    assert_eq!(keys.in_group(OWN), shared);
    assert!(keys.in_group(SHARED).is_empty());
    assert_eq!(keys.items.borrow().len(), items.len());
    assert_eq!(untouched(&lab.from, &lab.to), Some(true));
    assert!(!old_place_left(&lab.from));
    // The move's own steps wait for the way back's last run.
    assert!(matches!(
        move_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));

    // A later run removes what is left in the group's folder.
    assert_eq!(back(&lab, &keys).unwrap(), Report::at(Stage::Before));
    assert_eq!(stage_now(&lab), Stage::Before);
    assert!(lab.from.is_dir() && !exists(&lab.to) && no_leftovers(&lab));
    assert_eq!(untouched(&lab.from, &lab.to), Some(true));
    assert!(!old_place_left(&lab.from));
    assert_eq!(contents(&lab.from), before);
    assert_eq!(keys.in_group(OWN), shared);
    assert!(keys.in_group(SHARED).is_empty());
    // The old place names its keys as the new one did.
    assert_eq!(crate::identity_store::keychain_item(&lab.from), identity);
    // Folders are made in the old place again; no op runs on the place in
    // the group, and none makes it.
    assert!(crate::paths::ensure_private_dir(&lab.from.join("chat")).is_ok());
    assert!(matches!(in_use(&lab.to), Err(MoveError::Refused(_))));
    assert!(!exists(&lab.to));
    // Again: nothing to do.
    assert_eq!(back(&lab, &keys).unwrap(), Report::at(Stage::Before));
    assert_eq!(keys.in_group(OWN), shared);

    // And it moves again, and comes back again.
    let again = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((again.stage, again.copied), (Stage::Moved, 4));
    finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(keys.in_group(SHARED), shared);
    assert!(keys.in_group(OWN).is_empty());
    assert_eq!(back_home(&lab, &keys).unwrap().stage, Stage::Before);
    assert_eq!(keys.in_group(OWN), shared);
    assert!(keys.in_group(SHARED).is_empty());
    assert_eq!(contents(&lab.from), before);
    assert!(no_leftovers(&lab));
}

/// Only a finished move is taken back: a profile in its old place has
/// nothing to take back, and one moved and not finished is finished first.
#[test]
fn the_way_back_waits_for_a_finished_move() {
    let lab = lab();
    let keys = MapKeys::default();
    profile(&lab, &keys);
    let own = keys.in_group(OWN);
    let all = everything(&lab);
    assert_eq!(back(&lab, &keys).unwrap(), Report::at(Stage::Before));
    assert_eq!(keys.in_group(OWN), own);
    assert!(keys.in_group(SHARED).is_empty());
    assert_eq!(everything(&lab), all);

    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    for halfway in [false, true] {
        if halfway {
            std::fs::rename(&lab.to, &lab.moving).unwrap();
        }
        let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
        let all = everything(&lab);
        match back(&lab, &keys) {
            Err(MoveError::Refused(why)) => assert!(why.contains("not finished"), "{why}"),
            other => panic!("not refused: {other:?}"),
        }
        assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
        assert_eq!(everything(&lab), all, "halfway {halfway}");
    }
}

/// Stopped at each change of a key (four copied into the app's own group,
/// then four removed from the shared one), the way back goes on when it is
/// run again. The folder is never in the old place while a key is in two
/// groups, and the shared group has every key while the folder is in it.
#[test]
fn a_way_back_that_stopped_goes_on_from_where_it_stopped() {
    each_way(|_| stopped_at_each_key());
}

fn stopped_at_each_key() {
    for stop in 1..=8 {
        let lab = lab();
        let keys = MapKeys::default();
        finished(&lab, &keys);
        let shared = keys.in_group(SHARED);
        let before = contents(&lab.to);
        keys.fail_at.set(stop);
        assert!(
            matches!(back(&lab, &keys), Err(MoveError::Stopped(_))),
            "stop {stop}"
        );
        assert!(!lab.from.is_dir(), "stop {stop}");
        if stop <= 4 {
            assert_eq!(stage_now(&lab), Stage::BackBegun, "stop {stop}");
            assert_eq!(keys.in_group(SHARED), shared, "stop {stop}");
            assert_eq!(keys.in_group(OWN).len(), stop - 1, "stop {stop}");
            assert_eq!(contents(&lab.to), before, "stop {stop}");
        } else {
            assert_eq!(stage_now(&lab), Stage::BackHalfway, "stop {stop}");
            assert_eq!(keys.in_group(OWN), shared, "stop {stop}");
            assert_eq!(keys.in_group(SHARED).len(), 4 - (stop - 5), "stop {stop}");
            assert!(left_here(&lab.from).unwrap(), "stop {stop}");
        }
        keys.reset();
        let report = back_home(&lab, &keys).unwrap();
        assert_eq!(report.stage, Stage::Before, "stop {stop}");
        if stop <= 4 {
            assert_eq!(
                (report.already, report.copied, report.removed),
                (stop - 1, 4 - (stop - 1), 4),
                "stop {stop}"
            );
        } else {
            assert_eq!(
                (report.files, report.copied, report.removed),
                (0, 0, 4 - (stop - 5)),
                "stop {stop}"
            );
        }
        assert_eq!(keys.in_group(OWN), shared, "stop {stop}");
        assert!(keys.in_group(SHARED).is_empty(), "stop {stop}");
        assert_eq!(contents(&lab.from), before, "stop {stop}");
        assert!(!exists(&lab.to) && no_leftovers(&lab), "stop {stop}");
        assert_eq!(stage_now(&lab), Stage::Before, "stop {stop}");
    }
}

/// Stopped between its renames (the keys still in the group, or out of it;
/// the mark still in the old place, or taken; the copy in the old place and
/// the kept folder whole, or half removed; the copy in the old place and the
/// mark under the copy's name, as the one step leaves them), the way back
/// goes on, and the move's own steps wait for it.
#[test]
fn a_way_back_stopped_between_its_renames_goes_on() {
    each_way(|one_step| {
        for case in 0..6 {
            stopped_between_the_renames(case, one_step);
        }
    });
}

fn stopped_between_the_renames(case: usize, one_step: bool) {
    let lab = lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    let shared = keys.in_group(SHARED);
    let before = contents(&lab.to);
    halfway_back(&lab, &keys, &items);
    if case >= 1 {
        for item in &items {
            take(&keys, SHARED, item);
        }
    }
    if case >= 2 {
        std::fs::remove_file(&lab.from).unwrap();
        // The place is empty, and still nothing is opened there.
        assert!(old_place_left(&lab.from));
    }
    if case >= 3 {
        std::fs::rename(&lab.back_moving, &lab.from).unwrap();
    }
    if case == 4 {
        std::fs::remove_file(lab.back_kept.join("contacts.sqlite")).unwrap();
        std::fs::remove_dir_all(lab.back_kept.join("chat")).unwrap();
    }
    if case == 5 {
        std::fs::write(&lab.back_moving, crate::profile_use::LEFT_HERE).unwrap();
    }
    let at = if case >= 3 {
        Stage::BackMoved
    } else {
        Stage::BackHalfway
    };
    let told = format!("case {case}, one step {one_step}");
    assert_eq!(stage_now(&lab), at, "{told}");
    // With the folder in the old place the keys are in one group, and an
    // engine may open it.
    assert_eq!(untouched(&lab.from, &lab.to), Some(case >= 3), "{told}");
    assert_eq!(old_place_left(&lab.from), case < 3, "{told}");
    let (own_now, shared_now) = (keys.in_group(OWN), keys.in_group(SHARED));
    let all = everything(&lab);
    let steps: [Step; 3] = [move_with, finish_with, undo_with];
    for run in steps {
        match run(&lab.from, &lab.to, SHARED, &keys) {
            Err(MoveError::Refused(why)) => assert!(why.contains("way back"), "{why}"),
            other => panic!("{told}: not refused: {other:?}"),
        }
    }
    assert_eq!(
        (keys.in_group(OWN), keys.in_group(SHARED)),
        (own_now, shared_now)
    );
    assert_eq!(everything(&lab), all, "{told}");

    let report = back_home(&lab, &keys).unwrap();
    assert_eq!(
        (report.stage, report.files, report.copied, report.removed),
        (Stage::Before, 0, 0, if case == 0 { 4 } else { 0 }),
        "{told}"
    );
    assert_eq!(
        report.one_step,
        case < 2 && one_step && cfg!(target_os = "macos"),
        "{told}"
    );
    assert_eq!(keys.in_group(OWN), shared, "{told}");
    assert!(keys.in_group(SHARED).is_empty(), "{told}");
    assert_eq!(contents(&lab.from), before, "{told}");
    assert!(!exists(&lab.to) && no_leftovers(&lab), "{told}");
    assert!(!old_place_left(&lab.from), "{told}");
}

/// The copy and the mark change places in one step where the file system
/// has that step (this test's temporary folder is on one that has: APFS):
/// the place is a folder at once, the mark lies under the copy's name, and
/// nothing was in between.
#[cfg(target_os = "macos")]
#[test]
fn the_copy_and_the_mark_change_places_in_one_step() {
    let dir = tempfile::tempdir().unwrap();
    let (copy, place) = (dir.path().join("Raven.moving"), dir.path().join("Raven"));
    let mark = crate::profile_use::LEFT_HERE;
    std::fs::create_dir(&copy).unwrap();
    std::fs::write(copy.join("file"), b"of the profile").unwrap();
    std::fs::write(&place, mark).unwrap();
    assert!(swap(&copy, &place));
    assert_eq!(
        std::fs::read(place.join("file")).unwrap(),
        b"of the profile"
    );
    assert!(left_here(&copy).unwrap());
    // The whole last step, with the one step: the mark is gone after it.
    std::fs::remove_file(&copy).unwrap();
    std::fs::rename(&place, &copy).unwrap();
    std::fs::write(&place, mark).unwrap();
    assert!(into_place(&copy, &place).unwrap());
    assert!(place.join("file").is_file() && !exists(&copy));
    // On a system without it: the mark first, then the rename.
    std::fs::rename(&place, &copy).unwrap();
    std::fs::write(&place, mark).unwrap();
    no_swap_for_test(true);
    assert!(!swap(&copy, &place));
    assert!(left_here(&place).unwrap() && copy.is_dir());
    assert!(!into_place(&copy, &place).unwrap());
    no_swap_for_test(false);
    assert!(place.join("file").is_file() && !exists(&copy));
    // A step that does not go (one of the two is not there) leaves both as
    // they were, and the last step stops with the mark in its place.
    std::fs::rename(&place, dir.path().join("aside")).unwrap();
    std::fs::write(&place, mark).unwrap();
    assert!(!swap(&copy, &place));
    assert!(matches!(
        into_place(&copy, &place),
        Err(MoveError::Stopped(_))
    ));
    assert!(left_here(&place).unwrap());
    // Something else in the place is not swapped away.
    std::fs::rename(dir.path().join("aside"), &copy).unwrap();
    std::fs::write(&place, b"not the mark").unwrap();
    assert!(matches!(
        into_place(&copy, &place),
        Err(MoveError::Stopped(_))
    ));
    assert_eq!(std::fs::read(&place).unwrap(), b"not the mark");
    assert!(copy.join("file").is_file());
}

fn back_refusal(lab: &Lab, keys: &MapKeys, group: &str, to: &Path) -> String {
    let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
    let all = everything(lab);
    match back_with(&lab.from, to, group, keys) {
        Err(MoveError::Refused(why)) => {
            assert_eq!(keys.in_group(OWN), own, "{why}");
            assert_eq!(keys.in_group(SHARED), shared, "{why}");
            assert_eq!(everything(lab), all, "{why}");
            assert!(
                !exists(&lab.back_moving) && !exists(&lab.back_kept),
                "{why}"
            );
            assert_eq!(stage_now(lab), Stage::Finished, "{why}");
            why
        }
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_way_back_is_refused_with_nothing_changed() {
    let mut said = Vec::new();
    // A group's name that is none; a new place outside a group, or at
    // another place below it.
    {
        let lab = lab();
        let keys = MapKeys::default();
        finished(&lab, &keys);
        said.push(back_refusal(&lab, &keys, "group raven", &lab.to));
        said.push(back_refusal(&lab, &keys, OWN, &lab.to));
        let outside = lab.home.join("Library/Other/RavenMoveLab");
        std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
        said.push(back_refusal(&lab, &keys, SHARED, &outside));
        let elsewhere = lab.group_root.join("Library/Application Support/Elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        said.push(back_refusal(&lab, &keys, SHARED, &elsewhere));
    }
    // A Raven passphrase set on the moved profile; a link in it; a key in
    // another app group, or in two groups outside the shared one; the
    // identity key outside the shared group only, or nowhere; a damaged key;
    // another identity key outside the shared group.
    for case in 0..8 {
        let lab = lab();
        let keys = MapKeys::default();
        let items = finished(&lab, &keys);
        let identity = items.iter().find(|i| i.kind == Kind::Identity).unwrap();
        let hist = items.iter().find(|i| i.kind == Kind::HistKey).unwrap();
        match case {
            0 => {
                let backend = crate::identity_store::IdentityStoreBackend::PassphraseVault;
                std::fs::write(
                    lab.to.join("identity.backend"),
                    format!("{}\n", backend.as_str()),
                )
                .unwrap();
            }
            1 => std::os::unix::fs::symlink("/etc/hosts", lab.to.join("chat/link")).unwrap(),
            2 => keys.put("group.other.test", hist, &[9u8; 32]),
            3 => {
                keys.put(OWN, hist, &[9u8; 32]);
                keys.put("other.app.test", hist, &[9u8; 32]);
            }
            4 => {
                let value = keys.value(SHARED, identity).unwrap();
                take(&keys, SHARED, identity);
                keys.put(OWN, identity, &value);
            }
            5 => take(&keys, SHARED, identity),
            6 => keys.put(SHARED, hist, &[9u8; 31]),
            _ => keys.put(OWN, identity, &[0x55u8; 32]),
        }
        said.push(back_refusal(&lab, &keys, SHARED, &lab.to));
    }
    // What is said names no folder, group or key.
    let lab = lab();
    for why in &said {
        for word in [
            lab.root.to_str().unwrap(),
            "Containers",
            "RavenMoveLab",
            OWN,
            SHARED,
            "other.app",
            "group.other",
            "ios-app-container",
        ] {
            assert!(!why.contains(word), "{why:?} names {word:?}");
        }
    }
    assert_eq!(said.len(), 12);
    assert!(
        said.iter().all(|why| !why.contains("run this again")),
        "{said:?}"
    );
    let mut different = said.clone();
    different.sort();
    different.dedup();
    assert!(different.len() >= 10, "{said:?}");
}

/// The way back checks both places as every step does. Named for another
/// old place, the folders would read "finished", and the profile would come
/// to lie where its keys' names are not its own.
#[test]
fn a_way_back_checks_both_places() {
    let lab = lab();
    let keys = MapKeys::default();
    finished(&lab, &keys);
    let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
    let all = everything(&lab);
    let other_from = lab.home.join("Library/Application Support/Other");
    assert!(matches!(
        back_with(&other_from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
    assert_eq!(everything(&lab), all);
    assert_eq!(stage_now(&lab), Stage::Finished);
}

/// The way back runs alone and on a profile nothing has open: not under an
/// op of the tunnel's engine, not beside another step, not while a node has
/// the profile (the tunnel's, in the group's folder).
#[test]
fn a_way_back_waits_for_the_profiles_node_and_runs_alone() {
    let lab = lab();
    let keys = MapKeys::default();
    finished(&lab, &keys);
    // Each of these says to run it again: the app tries a way back that
    // was refused in these words a few times, and no other refusal.
    let again = "run this again";
    let op = in_use(&lab.to).unwrap().unwrap();
    let why = back_refusal(&lab, &keys, SHARED, &lab.to);
    assert!(why.contains("in use") && why.contains(again), "{why}");
    drop(op);
    let step = flock(&lab.group_root.join(".raven-profile-move.lock"));
    let why = back_refusal(&lab, &keys, SHARED, &lab.to);
    assert!(why.contains("another step") && why.contains(again), "{why}");
    drop(step);
    let lock = crate::ipc::instance_lock_path(&crate::ipc::default_socket_path(&lab.to));
    let node = flock(&lock);
    let why = back_refusal(&lab, &keys, SHARED, &lab.to);
    assert!(why.contains("node") && why.contains(again), "{why}");
    drop(node);
    assert_eq!(back_home(&lab, &keys).unwrap().stage, Stage::Before);

    // With the folder back in the old place, a node that has it open there
    // holds off what is left of the way back.
    let lab = self::lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    halfway_back(&lab, &keys, &items);
    for item in &items {
        take(&keys, SHARED, item);
    }
    std::fs::remove_file(&lab.from).unwrap();
    std::fs::rename(&lab.back_moving, &lab.from).unwrap();
    assert_eq!(stage_now(&lab), Stage::BackMoved);
    let lock = crate::ipc::instance_lock_path(&crate::ipc::default_socket_path(&lab.from));
    let node = flock(&lock);
    match back(&lab, &keys) {
        Err(MoveError::Refused(why)) => assert!(why.contains("node"), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
    assert!(lab.back_kept.is_dir());
    drop(node);
    assert_eq!(back(&lab, &keys).unwrap().stage, Stage::Before);
    assert!(no_leftovers(&lab));
}

/// The profile's node stopped and the profile in the group's folder: the
/// shared group's keys are the profile's. A copy outside it that an earlier
/// way back left is made again from the group's when that changed since,
/// and one whose key the profile no longer has goes.
#[test]
fn a_copy_an_earlier_way_back_left_is_made_again_from_the_groups() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
    let hist = items.iter().find(|i| i.kind == Kind::HistKey).unwrap();
    keys.put(OWN, session, &[1u8; 90]);
    keys.put(OWN, hist, &keys.value(SHARED, hist).unwrap());
    let gone = Item {
        account: session.account.replace("abab", "efef"),
        ..session.clone()
    };
    keys.put(OWN, &gone, &[2u8; 90]);
    std::fs::create_dir_all(lab.back_moving.join("chat")).unwrap();
    std::fs::write(lab.back_moving.join("stray"), b"x").unwrap();
    assert_eq!(stage_now(&lab), Stage::BackBegun);
    let shared = keys.in_group(SHARED);
    let before = contents(&lab.to);
    let report = back_home(&lab, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.already, report.removed),
        (Stage::Before, 3, 1, 1 + 4)
    );
    assert_eq!(keys.in_group(OWN), shared);
    assert_eq!(keys.value(OWN, session), Some(vec![6u8; 90]));
    assert_eq!(keys.value(OWN, &gone), None);
    assert!(keys.in_group(SHARED).is_empty());
    assert_eq!(contents(&lab.from), before);
    assert!(!exists(&lab.from.join("stray")));
}

/// A way back that stopped early left the profile whole in the group's
/// folder. When Keep watch is wanted again, a move has nothing to do, an
/// undo is over, and a finish takes the way back's copies away: the folder
/// beside the old place and the keys outside the group.
#[test]
fn a_finish_tidies_a_way_back_that_stopped_early() {
    let lab = lab();
    let keys = MapKeys::default();
    finished(&lab, &keys);
    let shared = keys.in_group(SHARED);
    let before = contents(&lab.to);
    keys.fail_at.set(3);
    assert!(matches!(back(&lab, &keys), Err(MoveError::Stopped(_))));
    keys.reset();
    assert_eq!(stage_now(&lab), Stage::BackBegun);
    assert_eq!(keys.in_group(OWN).len(), 2);
    assert!(lab.back_moving.is_dir());

    assert_eq!(
        move_with(&lab.from, &lab.to, SHARED, &keys).unwrap(),
        Report::at(Stage::BackBegun)
    );
    assert!(matches!(
        undo_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert_eq!(keys.in_group(OWN).len(), 2);
    assert_eq!(keys.in_group(SHARED), shared);

    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((report.stage, report.removed), (Stage::Finished, 2));
    assert!(keys.in_group(OWN).is_empty() && no_leftovers(&lab));
    assert_eq!(keys.in_group(SHARED), shared);
    assert_eq!(contents(&lab.to), before);
    assert_eq!(stage_now(&lab), Stage::Finished);
    assert!(left_here(&lab.from).unwrap());
    assert!(in_use(&lab.to).unwrap().is_some());
    // And it is taken back from there as from any finished move.
    assert_eq!(back_home(&lab, &keys).unwrap().stage, Stage::Before);
    assert_eq!(keys.in_group(OWN), shared);
}

/// After an earlier try that stopped, its copies of the keys are outside
/// the group still. A new try that is refused, or whose copy does not go,
/// changes nothing of them and leaves the stage at back-begun (or brings it
/// there, where the copy's folder had gone), so that a finish or a later
/// way back still tidies them: the stage never reads "finished" over keys
/// left outside the group.
#[test]
fn a_way_back_tried_again_in_vain_stays_begun() {
    for case in 0..3 {
        let lab = lab();
        let keys = MapKeys::default();
        let items = finished(&lab, &keys);
        let shared = keys.in_group(SHARED);
        keys.fail_at.set(3);
        assert!(matches!(back(&lab, &keys), Err(MoveError::Stopped(_))));
        keys.reset();
        assert_eq!(stage_now(&lab), Stage::BackBegun);
        let own = keys.in_group(OWN);
        assert_eq!(own.len(), 2);
        let hist = items.iter().find(|i| i.kind == Kind::HistKey).unwrap();
        if case == 2 {
            // The copy's folder is gone, the keys' copies are not: the
            // folders read "finished", and a try whose copy does not go
            // leaves its folder as the sign of them.
            std::fs::remove_dir_all(&lab.back_moving).unwrap();
            assert_eq!(stage_now(&lab), Stage::Finished);
        }
        if case == 0 {
            // Refused at the look at the keys: the earlier copy is as it was.
            keys.put("other.app.test", hist, &[9u8; 32]);
            let all = everything(&lab);
            assert!(matches!(back(&lab, &keys), Err(MoveError::Refused(_))));
            assert_eq!(everything(&lab), all);
            take(&keys, "other.app.test", hist);
        } else {
            // The copy does not go (a link in the profile).
            let link = lab.to.join("chat/link");
            std::os::unix::fs::symlink("/etc/hosts", &link).unwrap();
            assert!(matches!(back(&lab, &keys), Err(MoveError::Refused(_))));
            std::fs::remove_file(&link).unwrap();
        }
        assert_eq!(stage_now(&lab), Stage::BackBegun, "case {case}");
        assert_eq!(keys.in_group(OWN), own, "case {case}");
        assert_eq!(keys.in_group(SHARED), shared, "case {case}");
        let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        assert_eq!((report.stage, report.removed), (Stage::Finished, 2));
        assert!(keys.in_group(OWN).is_empty() && no_leftovers(&lab));
    }
}

/// With the profile in its old place and no way back under way, the look at
/// the keys is all a way back does: what the shared group has of the profile
/// goes (a move that was undone and stopped left it, or a keychain gave it
/// back after the last sign of a way back had gone), the app's own group's
/// value stays, and a key only the shared group has is taken over. A
/// profile whose keys are not in the keychain at all passes.
#[test]
fn in_the_old_place_a_way_back_only_looks_at_the_keys() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    let own = keys.in_group(OWN);
    let all = everything(&lab);
    let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
    let identity = items.iter().find(|i| i.kind == Kind::Identity).unwrap();
    keys.put(SHARED, identity, &keys.value(OWN, identity).unwrap());
    keys.put(SHARED, session, &[1u8; 90]);
    let only_there = Item {
        account: session.account.replace("abab", "efef"),
        ..session.clone()
    };
    keys.put(SHARED, &only_there, &[3u8; 90]);
    let report = back(&lab, &keys).unwrap();
    assert_eq!(
        (report.stage, report.files, report.copied, report.removed),
        (Stage::Before, 0, 1, 3)
    );
    assert!(keys.in_group(SHARED).is_empty());
    let mut now = keys.in_group(OWN);
    assert_eq!(
        now.remove(&(only_there.service.to_owned(), only_there.account.clone())),
        Some(vec![3u8; 90])
    );
    assert_eq!(now, own);
    assert_eq!(everything(&lab), all);
    assert_eq!(back(&lab, &keys).unwrap(), Report::at(Stage::Before));

    // Another identity key in the shared group: neither is removed.
    keys.put(SHARED, identity, &[0x66u8; 32]);
    assert!(matches!(back(&lab, &keys), Err(MoveError::Stopped(_))));
    assert_eq!(keys.value(SHARED, identity), Some(vec![0x66u8; 32]));
    assert_eq!(
        keys.value(OWN, identity),
        own.get(&(identity.service.to_owned(), identity.account.clone()))
            .cloned()
    );
    take(&keys, SHARED, identity);

    // A key in another app group: the look does not pass.
    keys.put("group.other.test", session, &[1u8; 90]);
    match back(&lab, &keys) {
        Err(MoveError::Stopped(why)) => assert!(why.contains("app group"), "{why}"),
        other => panic!("not stopped: {other:?}"),
    }
    take(&keys, "group.other.test", session);

    // Keys that are not in the keychain at all (a Raven passphrase keeps
    // them in the profile's vault): nothing to look at.
    for item in &items {
        take(&keys, OWN, item);
    }
    assert_eq!(back(&lab, &keys).unwrap(), Report::at(Stage::Before));
}

/// A move that stopped after its copies (the folder's in the group's
/// folder, keys in the shared group) and is not gone on with: the look in
/// the old place takes both away, as an undo does, and a later move starts
/// anew.
#[test]
fn in_the_old_place_what_a_stopped_move_left_goes() {
    let lab = lab();
    let keys = MapKeys::default();
    profile(&lab, &keys);
    let own = keys.in_group(OWN);
    let all = everything(&lab);
    keys.fail_at.set(3);
    assert!(matches!(
        move_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Stopped(_))
    ));
    keys.reset();
    assert!(lab.moving.is_dir() && keys.in_group(SHARED).len() == 2);
    std::fs::write(lab.from.with_file_name("RavenMoveLab.leaving"), b"half").unwrap();
    assert_eq!(stage_now(&lab), Stage::Before);
    let report = back(&lab, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Before, 0, 2)
    );
    assert!(keys.in_group(SHARED).is_empty() && !exists(&lab.moving));
    assert_eq!(keys.in_group(OWN), own);
    assert_eq!(everything(&lab), all);
    assert_eq!(
        move_with(&lab.from, &lab.to, SHARED, &keys).unwrap().copied,
        4
    );
}

/// The last run removes what is left in the group's folder only after the
/// look at the keys, and only while the old place has the profile's record.
/// Where the folder does not go, the run still says that the look passed:
/// its answer is good, the stage stays back-moved, and a later run removes
/// it.
#[test]
fn what_is_left_in_the_group_goes_after_the_look_at_the_keys() {
    // The look does not pass: an error, and the kept folder stays.
    let lab = lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    assert_eq!(back(&lab, &keys).unwrap().stage, Stage::BackMoved);
    let hist = items.iter().find(|i| i.kind == Kind::HistKey).unwrap();
    keys.put("group.other.test", hist, &[9u8; 32]);
    std::fs::write(&lab.back_moving, crate::profile_use::LEFT_HERE).unwrap();
    assert!(matches!(back(&lab, &keys), Err(MoveError::Stopped(_))));
    assert!(lab.back_kept.join("contacts.sqlite").is_file());
    assert!(left_here(&lab.back_moving).unwrap());
    take(&keys, "group.other.test", hist);

    // The old place has lost its record: the last other copy stays.
    let record = lab.from.join("identity.backend");
    let saved = std::fs::read(&record).unwrap();
    std::fs::remove_file(&record).unwrap();
    assert_eq!(back(&lab, &keys).unwrap().stage, Stage::BackMoved);
    assert!(lab.back_kept.join("contacts.sqlite").is_file());
    std::fs::write(&record, saved).unwrap();

    // The folder cannot be removed now (its own folder may not be written).
    // SAFETY: no arguments, no state.
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        let above = lab.back_kept.parent().unwrap().to_path_buf();
        std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o500)).unwrap();
        let report = back(&lab, &keys).unwrap();
        std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(report.stage, Stage::BackMoved);
        assert_eq!(stage_now(&lab), Stage::BackMoved);
    }
    assert_eq!(back(&lab, &keys).unwrap(), Report::at(Stage::Before));
    assert!(no_leftovers(&lab));
}

/// A mark under the copy's name while the profile is in the group's folder
/// (no stop leaves one there) reads as no copy, and is out of the way of a
/// way back's copy.
#[test]
fn a_mark_under_the_copys_name_is_out_of_the_way() {
    let lab = lab();
    let keys = MapKeys::default();
    finished(&lab, &keys);
    let shared = keys.in_group(SHARED);
    std::fs::write(&lab.back_moving, crate::profile_use::LEFT_HERE).unwrap();
    assert_eq!(stage_now(&lab), Stage::Finished);
    assert_eq!(back_home(&lab, &keys).unwrap().stage, Stage::Before);
    assert_eq!(keys.in_group(OWN), shared);
    assert!(no_leftovers(&lab));
}

/// Between the renames a key leaves the shared group only once the app's
/// own group has the same: one that went from there since, or holds another
/// value, is copied from the shared group first and read back, and the
/// shared one stays until that is done. With a key in one group more, or in
/// another app group only, or with another identity key in the app's own
/// group, the way back stops: nothing of that key is removed, and the
/// folder is in neither place.
#[test]
fn a_key_leaves_the_group_only_once_the_apps_own_group_has_the_same() {
    for case in 0..7 {
        let lab = lab();
        let keys = MapKeys::default();
        let items = finished(&lab, &keys);
        let shared = keys.in_group(SHARED);
        halfway_back(&lab, &keys, &items);
        let hist = items.iter().find(|i| i.kind == Kind::HistKey).unwrap();
        let identity = items.iter().find(|i| i.kind == Kind::Identity).unwrap();
        let value = keys.value(SHARED, hist);
        match case {
            0 | 5 | 6 => take(&keys, OWN, hist),
            1 => keys.put(OWN, hist, &[0x33u8; 32]),
            2 => keys.put("other.app.test", hist, &[0x33u8; 32]),
            3 => {
                take(&keys, OWN, hist);
                keys.put("group.other.test", hist, &value.clone().unwrap());
            }
            _ => keys.put(OWN, identity, &[0x55u8; 32]),
        }
        // The copy into the app's own group does not go (the second change:
        // the identity's removal from the shared group is the first), or
        // reads back otherwise.
        if case == 5 {
            keys.fail_at.set(2);
        }
        if case == 6 {
            keys.garbles_own.set(true);
        }
        let done = back_home(&lab, &keys);
        if case >= 2 {
            assert!(matches!(done, Err(MoveError::Stopped(_))), "case {case}");
            assert_eq!(keys.value(SHARED, hist), value, "case {case}");
            assert_eq!(stage_now(&lab), Stage::BackHalfway, "case {case}");
            assert!(!lab.from.is_dir() && lab.back_kept.is_dir(), "case {case}");
            if case == 4 {
                // Both identity keys are where they were.
                assert_eq!(keys.value(OWN, identity), Some(vec![0x55u8; 32]));
                assert_eq!(
                    keys.in_group(SHARED).len(),
                    shared.len(),
                    "nothing left the group"
                );
            }
            if case >= 5 {
                // Run again with a keychain that takes and keeps the copy.
                keys.reset();
                keys.garbles_own.set(false);
                let report = back_home(&lab, &keys).unwrap();
                assert_eq!(report.stage, Stage::Before, "case {case}");
                assert_eq!(keys.in_group(OWN), shared, "case {case}");
                assert!(keys.in_group(SHARED).is_empty(), "case {case}");
            }
            continue;
        }
        let report = done.unwrap();
        assert_eq!(
            (report.stage, report.copied, report.removed),
            (Stage::Before, 1, 4),
            "case {case}"
        );
        assert_eq!(keys.in_group(OWN), shared, "case {case}");
        assert!(keys.in_group(SHARED).is_empty(), "case {case}");
    }
}

/// With the folder back in the old place, what the shared group has of a
/// key goes, whatever it holds: the app's own group's value is the
/// profile's there (a keychain that gave a removed key back after a loss of
/// power gave back an older one). A key the own group lacks is taken over.
#[test]
fn in_the_old_place_the_apps_own_keys_are_the_profiles() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    let shared = keys.in_group(SHARED);
    halfway_back(&lab, &keys, &items);
    for item in &items {
        take(&keys, SHARED, item);
    }
    std::fs::remove_file(&lab.from).unwrap();
    std::fs::rename(&lab.back_moving, &lab.from).unwrap();
    assert_eq!(stage_now(&lab), Stage::BackMoved);
    let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
    let identity = items.iter().find(|i| i.kind == Kind::Identity).unwrap();
    let prekey = items.iter().find(|i| i.kind == Kind::Prekey).unwrap();
    // Given back to the shared group: an older value of one key, the same
    // value of another; and the own group lost a third.
    keys.put(SHARED, session, &[1u8; 90]);
    keys.put(SHARED, identity, &keys.value(OWN, identity).unwrap());
    let lost = keys.value(OWN, prekey).unwrap();
    take(&keys, OWN, prekey);
    keys.put(SHARED, prekey, &lost);
    let report = back(&lab, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Before, 1, 3)
    );
    assert_eq!(keys.in_group(OWN), shared);
    assert!(keys.in_group(SHARED).is_empty() && no_leftovers(&lab));

    // An identity key in the shared group that is not the own group's: the
    // identity never changes, so neither is removed, and the kept folder
    // stays as the sign that this needs a look.
    let lab = self::lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    assert_eq!(back(&lab, &keys).unwrap().stage, Stage::BackMoved);
    let identity = items.iter().find(|i| i.kind == Kind::Identity).unwrap();
    let own = keys.value(OWN, identity);
    keys.put(SHARED, identity, &[0x66u8; 32]);
    match back(&lab, &keys) {
        Err(MoveError::Stopped(why)) => assert!(why.contains("identity"), "{why}"),
        other => panic!("not stopped: {other:?}"),
    }
    assert_eq!(keys.value(OWN, identity), own);
    assert_eq!(keys.value(SHARED, identity), Some(vec![0x66u8; 32]));
    assert_eq!(stage_now(&lab), Stage::BackMoved);
}

/// The last look before the folder goes into the old place: a way back run
/// again under another group's name finds the keys still in an app group
/// (the first one), and stops with the folder in neither place.
#[test]
fn the_folder_stays_out_while_a_key_is_in_an_app_group() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = finished(&lab, &keys);
    let shared = keys.in_group(SHARED);
    halfway_back(&lab, &keys, &items);
    match back_with(&lab.from, &lab.to, "group.second.test", &keys) {
        Err(MoveError::Stopped(why)) => assert!(why.contains("app group"), "{why}"),
        other => panic!("not stopped: {other:?}"),
    }
    assert_eq!(stage_now(&lab), Stage::BackHalfway);
    assert!(!lab.from.is_dir() && left_here(&lab.from).unwrap());
    assert_eq!(keys.in_group(SHARED), shared);
    // The identity key in no group at all: the same.
    let identity = items.iter().find(|i| i.kind == Kind::Identity).unwrap();
    let seed = keys.value(OWN, identity).unwrap();
    take(&keys, OWN, identity);
    take(&keys, SHARED, identity);
    match back(&lab, &keys) {
        Err(MoveError::Stopped(why)) => assert!(why.contains("identity"), "{why}"),
        other => panic!("not stopped: {other:?}"),
    }
    assert!(!lab.from.is_dir());
    keys.put(OWN, identity, &seed);
    assert_eq!(back_home(&lab, &keys).unwrap().stage, Stage::Before);
    assert_eq!(keys.in_group(OWN), shared);
}

/// The keys come back into the app's own group, which is no app group: a
/// program whose adds go to one (another, or the shared one itself) stops
/// before the folder leaves the group, and no app group keeps a key of it.
#[test]
fn no_key_comes_back_into_an_app_group() {
    let lab = lab();
    let keys = MapKeys::default();
    finished(&lab, &keys);
    let shared = keys.in_group(SHARED);
    *keys.own.borrow_mut() = Some("group.other.test".into());
    match back(&lab, &keys) {
        Err(MoveError::Stopped(why)) => assert!(why.contains("app group"), "{why}"),
        other => panic!("not stopped: {other:?}"),
    }
    assert!(keys.in_group("group.other.test").is_empty());
    *keys.own.borrow_mut() = Some(SHARED.into());
    assert!(matches!(back(&lab, &keys), Err(MoveError::Stopped(_))));
    assert_eq!(keys.in_group(SHARED), shared);
    assert_eq!(keys.items.borrow().len(), shared.len());
    assert_eq!(stage_now(&lab), Stage::BackBegun);
    assert!(lab.to.is_dir() && !lab.from.is_dir());
    // With its own group it goes on.
    *keys.own.borrow_mut() = None;
    assert_eq!(back_home(&lab, &keys).unwrap().stage, Stage::Before);
    assert_eq!(keys.in_group(OWN), shared);
}

/// A key is read back from the app's own group before anything goes on:
/// one that reads otherwise than it was written stops the way back, the
/// profile whole in the group's folder and every key still in the group.
#[test]
fn a_key_that_reads_back_otherwise_stops_the_way_back() {
    let lab = lab();
    let keys = MapKeys::default();
    finished(&lab, &keys);
    let shared = keys.in_group(SHARED);
    let before = contents(&lab.to);
    keys.garbles_own.set(true);
    match back(&lab, &keys) {
        Err(MoveError::Stopped(why)) => assert!(why.contains("read back"), "{why}"),
        other => panic!("not stopped: {other:?}"),
    }
    assert_eq!(stage_now(&lab), Stage::BackBegun);
    assert_eq!(keys.in_group(SHARED), shared);
    assert_eq!(contents(&lab.to), before);
    assert!(!lab.from.is_dir() && !exists(&lab.back_kept));
    // The copy that read otherwise (the identity key's) did not stay.
    assert!(keys.in_group(OWN).is_empty());
    // Run again with a keychain that keeps what it is given.
    keys.garbles_own.set(false);
    let report = back_home(&lab, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.already),
        (Stage::Before, 4, 0)
    );
    assert_eq!(keys.in_group(OWN), shared);
    assert!(keys.in_group(SHARED).is_empty());
}

/// A profile with a session store in WAL mode comes back whole, with every
/// conversation's key in the app's own group only. Between the renames no
/// file of the profile is read: a store that cannot be read in the kept
/// folder does not hold the way back, in the one stage with the folder in
/// neither place.
#[test]
fn a_profile_with_a_session_store_comes_back() {
    for stop in [0, 5, 7] {
        let lab = lab();
        let keys = MapKeys::default();
        let items = profile(&lab, &keys);
        let store = crate::indexed_session_store::INDEXED_SESSION_METADATA_FILE;
        {
            let db = rusqlite::Connection::open(lab.from.join(store)).unwrap();
            db.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE indexed_session_heads (record_key BLOB PRIMARY KEY);",
            )
            .unwrap();
            for record in [0xabu8, 0xcd] {
                db.execute(
                    "INSERT INTO indexed_session_heads VALUES (?1)",
                    [vec![record; 32]],
                )
                .unwrap();
            }
        }
        // A second conversation, known by the store.
        let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
        let second = Item {
            account: session.account.replace("abab", "cdcd"),
            ..session.clone()
        };
        keys.put(OWN, &second, &[8u8; 90]);
        move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        let shared = keys.in_group(SHARED);
        assert_eq!(shared.len(), 5);
        let before = contents(&lab.to);
        keys.reset();
        if stop > 0 {
            keys.fail_at.set(stop + 1);
            assert!(
                matches!(back(&lab, &keys), Err(MoveError::Stopped(_))),
                "stop {stop}"
            );
            keys.reset();
            assert_eq!(stage_now(&lab), Stage::BackHalfway, "stop {stop}");
            // SAFETY: no arguments, no state.
            if stop == 7 && unsafe { libc::geteuid() } != 0 {
                use std::os::unix::fs::PermissionsExt;
                let kept = lab.back_kept.join(store);
                std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o000)).unwrap();
                assert!(crate::indexed_session_store::erase_record_keys(&lab.back_kept).is_err());
            }
        }
        assert_eq!(
            back_home(&lab, &keys).unwrap().stage,
            Stage::Before,
            "stop {stop}"
        );
        assert_eq!(keys.in_group(OWN), shared, "stop {stop}");
        assert!(keys.in_group(SHARED).is_empty(), "stop {stop}");
        assert_eq!(contents(&lab.from), before, "stop {stop}");
        assert!(no_leftovers(&lab), "stop {stop}");
    }
}

/// While the profile is whole in the group's folder, a session store that
/// cannot be read stops the way back before anything changes, and what is
/// said names no folder.
#[test]
fn a_store_that_cannot_be_read_stops_the_way_back_before_it_begins() {
    // SAFETY: no arguments, no state.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let lab = lab();
    let keys = MapKeys::default();
    finished(&lab, &keys);
    let store = lab
        .to
        .join(crate::indexed_session_store::INDEXED_SESSION_METADATA_FILE);
    std::fs::write(&store, b"not to be read").unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
    match back(&lab, &keys) {
        Err(MoveError::Stopped(why)) => {
            for word in [
                lab.root.to_str().unwrap(),
                "Containers",
                "RavenMoveLab",
                "sqlite",
            ] {
                assert!(!why.contains(word), "{why:?} names {word:?}");
            }
        }
        other => panic!("not stopped: {other:?}"),
    }
    assert_eq!(stage_now(&lab), Stage::Finished);
    assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
    assert!(no_leftovers(&lab));
}

/// Folders no move and no way back leave: every step is refused, and
/// nothing changes.
#[test]
fn folders_no_way_back_leaves_are_refused_by_every_step() {
    for case in 0..5 {
        let lab = lab();
        let keys = MapKeys::default();
        finished(&lab, &keys);
        match case {
            // A kept folder beside the profile in the group's folder.
            0 => std::fs::create_dir(&lab.back_kept).unwrap(),
            // A profile made again in the old place beside the moved one.
            1 => {
                std::fs::remove_file(&lab.from).unwrap();
                std::fs::create_dir(&lab.from).unwrap();
            }
            // A file where the way back's copy belongs.
            2 => std::fs::write(&lab.back_moving, b"a file").unwrap(),
            // A move's kept folder and a way back's copy at once.
            3 => {
                std::fs::create_dir(&lab.back_moving).unwrap();
                std::fs::create_dir(&lab.kept).unwrap();
            }
            // The profile in the old place, a kept folder in the group's,
            // and a move's copy beside that.
            _ => {
                std::fs::remove_file(&lab.from).unwrap();
                std::fs::rename(&lab.to, &lab.from).unwrap();
                std::fs::create_dir(&lab.back_kept).unwrap();
                std::fs::create_dir(&lab.moving).unwrap();
            }
        }
        let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
        let all = everything(&lab);
        let steps: [Step; 4] = [back_with, move_with, finish_with, undo_with];
        for run in steps {
            assert!(
                matches!(
                    run(&lab.from, &lab.to, SHARED, &keys),
                    Err(MoveError::Refused(_))
                ),
                "case {case}"
            );
        }
        assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
        assert_eq!(everything(&lab), all, "case {case}");
    }
}

/// The stages have their names, which the app reads.
#[test]
fn the_stages_of_the_way_back_are_named() {
    assert_eq!(
        [
            Stage::Before,
            Stage::Halfway,
            Stage::Moved,
            Stage::Finished,
            Stage::BackBegun,
            Stage::BackHalfway,
            Stage::BackMoved
        ]
        .map(Stage::as_str),
        [
            "before",
            "halfway",
            "moved",
            "finished",
            "back-begun",
            "back-halfway",
            "back-moved"
        ]
    );
}

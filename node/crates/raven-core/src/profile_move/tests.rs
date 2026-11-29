//! The profile move on a desktop: the folders as iOS lays them out (a
//! container and an app group's folder, in a temporary folder), the binding
//! as iOS makes it (`paths::bind_as_ios_for_test`), and a map for the
//! keychain's access groups. No keychain of this computer is touched.

use super::*;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

mod again;
mod back;

/// The app's own access group (on an iPhone it begins with the team's id)
/// and the one the app and its tunnel share.
const OWN: &str = "own.app.test";
const SHARED: &str = "group.app.test";
const PLACE: &str = "Library/Application Support/RavenMoveLab";

type Name = (String, String, String);

/// The keychain's groups. The `fail_at`-th change (an add or a delete,
/// counted from 1) fails, as a stop there would.
#[derive(Default)]
struct MapKeys {
    items: RefCell<BTreeMap<Name, Vec<u8>>>,
    changes: Cell<usize>,
    fail_at: Cell<usize>,
    /// Where an add that names no group goes, when not [`OWN`].
    own: RefCell<Option<String>>,
    /// An add that names no group keeps another value than it was given.
    garbles_own: Cell<bool>,
    /// An add into the shared group keeps another value than it was given.
    garbles_shared: Cell<bool>,
    /// A value in the shared group cannot be read.
    unreadable_shared: Cell<bool>,
}

impl MapKeys {
    fn change(&self) -> Result<(), String> {
        let n = self.changes.get() + 1;
        self.changes.set(n);
        if self.fail_at.get() == n {
            return Err("lab stop".into());
        }
        Ok(())
    }

    fn put(&self, group: &str, item: &Item, value: &[u8]) {
        self.items.borrow_mut().insert(
            (group.into(), item.service.into(), item.account.clone()),
            value.to_vec(),
        );
    }

    fn value(&self, group: &str, item: &Item) -> Option<Vec<u8>> {
        self.items
            .borrow()
            .get(&(group.into(), item.service.into(), item.account.clone()))
            .cloned()
    }

    fn in_group(&self, group: &str) -> BTreeMap<(String, String), Vec<u8>> {
        self.items
            .borrow()
            .iter()
            .filter(|((g, _, _), _)| g == group)
            .map(|((_, s, a), v)| ((s.clone(), a.clone()), v.clone()))
            .collect()
    }

    fn reset(&self) {
        self.changes.set(0);
        self.fail_at.set(0);
    }
}

impl Keys for MapKeys {
    fn groups(&self, service: &str, account: &str) -> Result<Vec<String>, String> {
        Ok(self
            .items
            .borrow()
            .keys()
            .filter(|(_, s, a)| s == service && a == account)
            .map(|(g, _, _)| g.clone())
            .collect())
    }

    fn get(
        &self,
        group: &str,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if group == SHARED && self.unreadable_shared.get() {
            return Err("lab: not to be read".into());
        }
        Ok(self
            .items
            .borrow()
            .get(&(group.into(), service.into(), account.into()))
            .map(|v| Zeroizing::new(v.clone())))
    }

    fn add(&self, group: &str, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
        self.change()?;
        let name = (group.to_owned(), service.to_owned(), account.to_owned());
        let mut items = self.items.borrow_mut();
        if items.contains_key(&name) {
            return Err("duplicate item".into());
        }
        let mut kept = value.to_vec();
        if group == SHARED && self.garbles_shared.get() {
            kept[0] ^= 1;
        }
        items.insert(name, kept);
        Ok(())
    }

    fn add_own(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
        let group = self.own.borrow().clone().unwrap_or_else(|| OWN.to_owned());
        if self.garbles_own.get() {
            let mut other = value.to_vec();
            other[0] ^= 1;
            return self.add(&group, service, account, &other);
        }
        self.add(&group, service, account, value)
    }

    fn delete(&self, group: &str, service: &str, account: &str) -> Result<bool, String> {
        self.change()?;
        Ok(self
            .items
            .borrow_mut()
            .remove(&(group.into(), service.into(), account.into()))
            .is_some())
    }

    fn accounts(&self, service: &str) -> Result<Vec<String>, String> {
        Ok(self
            .items
            .borrow()
            .keys()
            .filter(|(_, s, _)| s == service)
            .map(|(_, _, a)| a.clone())
            .collect())
    }
}

/// A container and an app group's folder in a temporary folder, bound as
/// iOS binds them while it lives (this thread only). While it lives this
/// thread's switch also holds Keep watch's gate open (`move_with` asks it)
/// in a debug build, whatever `RAVEN_LAB_KEEP_WATCH` the process has (a
/// release build's gate stays shut); a test of the gate shuts it itself.
struct Lab {
    _dir: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    group_root: PathBuf,
    from: PathBuf,
    kept: PathBuf,
    to: PathBuf,
    moving: PathBuf,
    /// The way back's two: the group's folder kept, and the copy beside
    /// the old place.
    back_kept: PathBuf,
    back_moving: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        crate::paths::bind_as_ios_for_test(None);
        crate::keep_watch_gate::set_lab_keep_watch_for_this_thread(None);
        // The instance locks a step took, where this computer keeps them.
        for dir in [&self.from, &self.to] {
            let lock = crate::ipc::instance_lock_path(&crate::ipc::default_socket_path(dir));
            if !lock.starts_with(&self.root) {
                let _ = std::fs::remove_file(lock);
            }
        }
    }
}

fn lab() -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let home = root.join("Containers/Data/Application/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9");
    let group_root = root.join("Containers/Shared/AppGroup/1B2C3D4E-5F60-7182-93A4-B5C6D7E8F9A0");
    std::fs::create_dir_all(home.join(PLACE)).unwrap();
    std::fs::create_dir_all(group_root.join("Library/Application Support")).unwrap();
    crate::paths::bind_as_ios_for_test(Some(&home));
    crate::keep_watch_gate::set_lab_keep_watch_for_this_thread(Some(true));
    let from = home.join(PLACE);
    let to = group_root.join(PLACE);
    Lab {
        kept: from.with_file_name("RavenMoveLab.kept"),
        moving: to.with_file_name("RavenMoveLab.moving"),
        back_kept: to.with_file_name("RavenMoveLab.kept"),
        back_moving: from.with_file_name("RavenMoveLab.moving"),
        _dir: dir,
        root,
        home,
        group_root,
        from,
        to,
    }
}

/// A profile with an identity in the iOS keychain, a few files and the four
/// kinds of keys in the app's own group. Its items.
fn profile(lab: &Lab, keys: &MapKeys) -> Vec<Item> {
    let p = &lab.from;
    std::fs::write(p.join("identity.backend"), "ios-keychain\n").unwrap();
    std::fs::write(p.join("contacts.sqlite"), vec![7u8; 70_000]).unwrap();
    std::fs::create_dir_all(p.join("chat/2026")).unwrap();
    std::fs::write(p.join("chat/2026/11.bin"), b"sealed history").unwrap();
    std::fs::write(p.join("chat/empty"), b"").unwrap();
    let (service, namespace) = crate::indexed_session_store::erase_namespace(p);
    let session = Item {
        kind: Kind::Session,
        service,
        account: format!("{namespace}:{}", "ab".repeat(32)),
        entry: String::new(),
    };
    keys.put(OWN, &session, &[5u8; 90]);
    let all = items(p, keys).unwrap();
    assert_eq!(
        all.len(),
        4,
        "identity, history key, one conversation, prekey state"
    );
    for (n, item) in all.iter().enumerate() {
        if item.kind != Kind::Session {
            keys.put(OWN, item, &[n as u8 + 1; 32]);
        }
    }
    all
}

fn moved(lab: &Lab, keys: &MapKeys) -> Vec<Item> {
    let items = profile(lab, keys);
    let report = move_with(&lab.from, &lab.to, SHARED, keys).unwrap();
    assert_eq!(report.stage, Stage::Moved);
    items
}

fn exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

#[test]
fn a_profile_moves_with_its_keys_and_keeps_its_binding() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    let identity_before = crate::identity_store::keychain_item(&lab.from);
    let history_before = crate::chat_history::history_key_item(&lab.from);
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Before);

    let report = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        report,
        Report {
            stage: Stage::Moved,
            files: 4,
            bytes: 70_000 + 14 + 13,
            copied: 4,
            already: 0,
            removed: 0,
            one_step: false,
        }
    );
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Moved);
    assert!(left_here(&lab.from).unwrap() && !exists(&lab.moving));
    assert_eq!(untouched(&lab.from, &lab.to), Some(false));
    assert!(old_place_left(&lab.from) && !old_place_left(&lab.to));
    // No profile is made in the old place any more.
    assert!(crate::paths::ensure_private_dir(&lab.from).is_err());
    assert!(crate::paths::ensure_private_dir(&lab.from.join("chat")).is_err());
    assert!(same_tree(&lab.to, &lab.kept).unwrap());
    // Every key is in the shared group, the same, and still in its own.
    for item in &items {
        assert_eq!(
            keys.value(SHARED, item),
            keys.value(OWN, item),
            "{:?}",
            item.kind
        );
        assert!(keys.value(OWN, item).is_some());
    }
    // The new place binds as the old one did: the same accounts, the same
    // sealed files.
    assert_eq!(
        crate::paths::profile_binding_path(&lab.to),
        Path::new("ios-app-container").join(PLACE)
    );
    assert_eq!(
        crate::identity_store::keychain_item(&lab.to),
        identity_before
    );
    assert_eq!(
        crate::chat_history::history_key_item(&lab.to),
        history_before
    );
    // The kept folder binds otherwise: nothing opens it as the profile.
    assert_ne!(
        crate::identity_store::keychain_item(&lab.kept),
        identity_before
    );
    // Again: nothing to do.
    let again = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(again, Report::at(Stage::Moved));
}

#[test]
fn finish_removes_the_kept_folder_and_every_key_outside_the_group() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved(&lab, &keys);
    // The moved profile's node ended its conversation in the group: its
    // old copy outside goes too.
    let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
    keys.items.borrow_mut().remove(&(
        SHARED.into(),
        session.service.into(),
        session.account.clone(),
    ));
    let shared = keys.in_group(SHARED);
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(report.stage, Stage::Finished);
    assert_eq!(report.removed, 4);
    assert!(keys.in_group(OWN).is_empty());
    assert_eq!(
        keys.in_group(SHARED),
        shared,
        "nothing in the group is touched"
    );
    assert!(!exists(&lab.kept));
    assert!(left_here(&lab.from).unwrap(), "the old place stays marked");
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Finished);
    // Again: nothing more; and no undo.
    let again = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((again.stage, again.removed), (Stage::Finished, 0));
    assert!(matches!(
        undo_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
}

#[test]
fn finish_waits_for_the_move_and_copies_a_lost_identity_key_again_first() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    assert!(matches!(
        finish_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    // The identity key in no group at all: nothing stands for the profile.
    let identity = items.iter().find(|i| i.kind == Kind::Identity).unwrap();
    let seed = keys.value(OWN, identity).unwrap();
    for group in [SHARED, OWN] {
        keys.items.borrow_mut().remove(&(
            group.into(),
            identity.service.into(),
            identity.account.clone(),
        ));
    }
    let own = keys.in_group(OWN);
    assert!(matches!(
        finish_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert_eq!(keys.in_group(OWN), own);
    assert!(exists(&lab.kept));
    // Gone from the shared group only (a keychain that lost its last word):
    // copied there again from the one kept outside, before that one goes.
    keys.put(OWN, identity, &seed);
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Moved, 1, 0)
    );
    assert_eq!(keys.value(SHARED, identity), Some(seed.to_vec()));
    assert!(keys.in_group(OWN).len() == 4 && exists(&lab.kept));
    // The run that had to copy removes nothing; a later one finishes.
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(
        (report.stage, report.copied, report.removed),
        (Stage::Finished, 0, 4)
    );
    assert!(keys.in_group(OWN).is_empty() && !exists(&lab.kept));
}

#[test]
fn undo_puts_the_profile_back_while_the_moved_one_is_as_it_came() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved(&lab, &keys);
    let own = keys.in_group(OWN);
    let report = undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((report.stage, report.removed), (Stage::Before, items.len()));
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Before);
    assert!(lab.from.is_dir() && untouched(&lab.from, &lab.to) == Some(true));
    assert!(!old_place_left(&lab.from));
    assert!(!exists(&lab.to) && !exists(&lab.kept) && !exists(&lab.moving));
    assert!(keys.in_group(SHARED).is_empty());
    assert_eq!(keys.in_group(OWN), own);
    assert_eq!(
        std::fs::read(lab.from.join("chat/2026/11.bin")).unwrap(),
        b"sealed history"
    );
    // And it moves again.
    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(keys.in_group(SHARED), own);
}

#[test]
fn undo_is_refused_once_the_moved_profile_was_used() {
    type Change = fn(&Lab, &MapKeys, &[Item]);
    let changes: [(&str, Change); 5] = [
        ("a file changed", |lab, _, _| {
            std::fs::write(lab.to.join("chat/2026/11.bin"), b"sealed historY").unwrap()
        }),
        ("a new file", |lab, _, _| {
            std::fs::write(lab.to.join("raven-node.log"), b"started").unwrap()
        }),
        ("a key changed in the group", |_, keys, items| {
            let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
            keys.put(SHARED, session, &[6u8; 90]);
        }),
        ("a new conversation's key in the group", |_, keys, items| {
            let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
            let new = Item {
                account: session.account.replace("abab", "cdcd"),
                ..session.clone()
            };
            keys.put(SHARED, &new, &[8u8; 90]);
        }),
        ("a conversation ended in the group", |_, keys, items| {
            let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
            keys.items.borrow_mut().remove(&(
                SHARED.into(),
                session.service.into(),
                session.account.clone(),
            ));
        }),
    ];
    for (what, change) in changes {
        let lab = lab();
        let keys = MapKeys::default();
        let items = moved(&lab, &keys);
        change(&lab, &keys, &items);
        let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
        assert!(
            matches!(
                undo_with(&lab.from, &lab.to, SHARED, &keys),
                Err(MoveError::Refused(_))
            ),
            "{what}"
        );
        assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Moved, "{what}");
        assert_eq!(
            (keys.in_group(OWN), keys.in_group(SHARED)),
            (own, shared),
            "{what}"
        );
    }
}

/// A move stopped at each change it makes goes on when run again, and ends
/// as a move that never stopped.
#[test]
fn a_move_that_stopped_goes_on_from_where_it_stopped() {
    let clean = {
        let lab = lab();
        let keys = MapKeys::default();
        moved(&lab, &keys);
        keys.in_group(SHARED)
    };
    for stop in 1..=4 {
        let lab = lab();
        let keys = MapKeys::default();
        profile(&lab, &keys);
        // An earlier copy that stopped in the middle, with a file the
        // profile does not have.
        std::fs::create_dir_all(lab.moving.join("chat")).unwrap();
        std::fs::write(lab.moving.join("stray"), b"x").unwrap();
        keys.fail_at.set(stop);
        assert!(
            matches!(
                move_with(&lab.from, &lab.to, SHARED, &keys),
                Err(MoveError::Stopped(_))
            ),
            "stop {stop}"
        );
        assert_eq!(
            stage(&lab.from, &lab.to).unwrap(),
            Stage::Before,
            "stop {stop}"
        );
        keys.reset();
        let report = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        assert_eq!(report.copied + report.already, 4, "stop {stop}");
        assert_eq!(report.already, stop - 1, "stop {stop}");
        assert_eq!(keys.in_group(SHARED), clean, "stop {stop}");
        assert!(same_tree(&lab.to, &lab.kept).unwrap(), "stop {stop}");
        assert!(!exists(&lab.to.join("stray")), "stop {stop}");
    }
}

/// Stopped between its two renames, a move is halfway: run again it ends,
/// and an undo from there puts the profile back.
#[test]
fn a_move_stopped_between_its_renames_ends_or_goes_back() {
    // Stopped before the old place was marked, or after.
    for (go_on, marked) in [(true, true), (true, false), (false, true), (false, false)] {
        let lab = lab();
        let keys = MapKeys::default();
        moved(&lab, &keys);
        std::fs::rename(&lab.to, &lab.moving).unwrap();
        if !marked {
            std::fs::remove_file(&lab.from).unwrap();
        }
        assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Halfway);
        if go_on {
            let report = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
            assert_eq!(report.stage, Stage::Moved);
            assert!(same_tree(&lab.to, &lab.kept).unwrap());
            assert!(left_here(&lab.from).unwrap(), "marked {marked}");
        } else {
            let report = undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
            assert_eq!((report.stage, report.removed), (Stage::Before, 4));
            assert!(keys.in_group(SHARED).is_empty());
            assert!(!exists(&lab.moving) && !exists(&lab.kept));
            assert!(lab.from.is_dir(), "marked {marked}");
        }
    }
}

/// A finish or an undo stopped at each change goes on when run again.
#[test]
fn a_finish_or_an_undo_that_stopped_goes_on() {
    for stop in 1..=4 {
        let lab = lab();
        let keys = MapKeys::default();
        moved(&lab, &keys);
        keys.reset();
        keys.fail_at.set(stop);
        assert!(matches!(
            finish_with(&lab.from, &lab.to, SHARED, &keys),
            Err(MoveError::Stopped(_))
        ));
        keys.reset();
        let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        assert_eq!(
            (report.stage, report.removed),
            (Stage::Finished, 4 - (stop - 1))
        );
        assert!(keys.in_group(OWN).is_empty() && !exists(&lab.kept));

        let lab = self::lab();
        let keys = MapKeys::default();
        moved(&lab, &keys);
        let own = keys.in_group(OWN);
        keys.reset();
        keys.fail_at.set(stop);
        assert!(matches!(
            undo_with(&lab.from, &lab.to, SHARED, &keys),
            Err(MoveError::Stopped(_))
        ));
        // The renames came first: the profile is back in its place.
        assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Before);
        keys.reset();
        undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        assert!(keys.in_group(SHARED).is_empty() && !exists(&lab.moving));
        assert_eq!(keys.in_group(OWN), own);
    }
}

/// Before the move nothing opens the group's copies: one an earlier move
/// left is made again from the profile's key when that changed since, and
/// one whose key the profile no longer has goes.
#[test]
fn an_earlier_copy_in_the_group_is_made_again_from_the_profile() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    let session = items.iter().find(|i| i.kind == Kind::Session).unwrap();
    keys.put(SHARED, session, &[1u8; 90]);
    let gone = Item {
        account: session.account.replace("abab", "efef"),
        ..session.clone()
    };
    keys.put(SHARED, &gone, &[2u8; 90]);
    let report = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((report.copied, report.removed), (4, 1));
    assert_eq!(keys.value(SHARED, session), Some(vec![5u8; 90]));
    assert_eq!(keys.value(SHARED, &gone), None);
}

fn refusal(lab: &Lab, keys: &MapKeys, group: &str, to: &Path) -> String {
    let own = keys.in_group(OWN);
    let shared = keys.in_group(SHARED);
    let tree_before = listing_of(&lab.from);
    match move_with(&lab.from, to, group, keys) {
        Err(MoveError::Refused(why)) => {
            assert_eq!(keys.in_group(OWN), own, "{why}");
            assert_eq!(keys.in_group(SHARED), shared, "{why}");
            assert_eq!(listing_of(&lab.from), tree_before, "{why}");
            assert!(!exists(&lab.moving) && !exists(&lab.kept), "{why}");
            why
        }
        other => panic!("not refused: {other:?}"),
    }
}

fn listing_of(dir: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            all.push(entry.path());
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                all.extend(listing_of(&entry.path()));
            }
        }
    }
    all.sort();
    all
}

#[test]
fn a_move_is_refused_with_nothing_changed() {
    let mut said = Vec::new();
    // No identity yet; one with a Raven passphrase.
    {
        let lab = lab();
        let keys = MapKeys::default();
        said.push(refusal(&lab, &keys, SHARED, &lab.to));
        let backend = crate::identity_store::IdentityStoreBackend::PassphraseVault;
        std::fs::write(
            lab.from.join("identity.backend"),
            format!("{}\n", backend.as_str()),
        )
        .unwrap();
        said.push(refusal(&lab, &keys, SHARED, &lab.to));
    }
    // A group's name that is none; a new place outside a group, or at
    // another place below it.
    {
        let lab = lab();
        let keys = MapKeys::default();
        profile(&lab, &keys);
        said.push(refusal(&lab, &keys, "group raven", &lab.to));
        said.push(refusal(&lab, &keys, "", &lab.to));
        let outside = lab.home.join("Library/Other/RavenMoveLab");
        std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
        said.push(refusal(&lab, &keys, SHARED, &outside));
        let elsewhere = lab.group_root.join("Library/Application Support/Elsewhere");
        said.push(refusal(&lab, &keys, SHARED, &elsewhere));
        let deeper = lab.group_root.join("Library/RavenMoveLab");
        said.push(refusal(&lab, &keys, SHARED, &deeper));
    }
    // A link in the profile; a key in two groups outside; the identity key
    // missing.
    for case in 0..3 {
        let lab = lab();
        let keys = MapKeys::default();
        let items = profile(&lab, &keys);
        match case {
            0 => std::os::unix::fs::symlink("/etc/hosts", lab.from.join("chat/link")).unwrap(),
            1 => keys.put("other.app.test", &items[1], &[9u8; 32]),
            _ => {
                keys.items.borrow_mut().remove(&(
                    OWN.into(),
                    items[0].service.into(),
                    items[0].account.clone(),
                ));
            }
        }
        said.push(refusal(&lab, &keys, SHARED, &lab.to));
    }
    // The new place's folder there already; the old one kept beside it.
    for case in 0..2 {
        let lab = lab();
        let keys = MapKeys::default();
        profile(&lab, &keys);
        let extra = if case == 0 { &lab.to } else { &lab.kept };
        std::fs::create_dir_all(extra).unwrap();
        let own = keys.in_group(OWN);
        match move_with(&lab.from, &lab.to, SHARED, &keys) {
            Err(MoveError::Refused(why)) => said.push(why),
            other => panic!("not refused: {other:?}"),
        }
        assert!(keys.in_group(SHARED).is_empty());
        assert_eq!(keys.in_group(OWN), own);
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
            "ios-app-container",
        ] {
            assert!(!why.contains(word), "{why:?} names {word:?}");
        }
    }
    assert_eq!(said.len(), 12);
}

/// The move asks Keep watch's gate itself, before anything else (review of
/// 95f0d3f, L1): with the gate shut (this thread's switch in a debug build;
/// a release build is shut whatever it says) it refuses with the gate's
/// hold, and the old place, the group's folder (not even the move's lock is
/// made there) and every key are as they were. Places and a group that the
/// move refuses with the gate open get the hold too: the gate is asked
/// before the places are looked at (review of 1d01b58, N2). With the gate
/// open again (a debug build) the same move goes through: the refusal was
/// the gate's. The lab gives the switch back when it goes.
#[test]
fn a_shut_gate_refuses_the_move_before_anything_is_touched() {
    use crate::keep_watch_gate::{set_lab_keep_watch_for_this_thread, KEEP_WATCH_HOLD};
    let lab = lab();
    let keys = MapKeys::default();
    profile(&lab, &keys);
    let home = listing_of(&lab.home);
    let group = listing_of(&lab.group_root);
    let all_keys = keys.items.borrow().clone();
    let unchanged = || {
        assert_eq!(listing_of(&lab.home), home);
        assert_eq!(listing_of(&lab.group_root), group);
        assert!(!exists(&lab.group_root.join(MOVE_LOCK)));
        assert!(!exists(&lab.to) && !exists(&lab.moving) && !exists(&lab.kept));
        assert_eq!(*keys.items.borrow(), all_keys);
        assert_eq!(keys.changes.get(), 0, "no key was added or removed");
        assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Before);
        assert!(!old_place_left(&lab.from));
    };
    // What `places`, `shared_group` and `check_places` refuse: a new place
    // whose folder is missing, one inside the old place, a group that is
    // not an app group's, and a new place outside the group's folder.
    let missing = lab.group_root.join("Missing").join("RavenMoveLab");
    let inside = lab.from.join("RavenMoveLab");
    let outside = lab.home.join("Library/RavenMoveLab");
    let bad = [
        (&missing, SHARED, "is missing"),
        (&inside, SHARED, "overlap"),
        (&lab.to, OWN, "not an app group's"),
        (&outside, SHARED, "not in an app group's folder"),
    ];
    set_lab_keep_watch_for_this_thread(Some(false));
    for _ in 0..2 {
        assert_eq!(
            move_with(&lab.from, &lab.to, SHARED, &keys),
            Err(MoveError::Refused(KEEP_WATCH_HOLD.to_owned()))
        );
        unchanged();
    }
    for (to, group, _) in bad {
        assert_eq!(
            move_with(&lab.from, to, group, &keys),
            Err(MoveError::Refused(KEEP_WATCH_HOLD.to_owned())),
            "{to:?} {group}"
        );
        unchanged();
    }
    if cfg!(debug_assertions) {
        set_lab_keep_watch_for_this_thread(Some(true));
        // With the gate open each is refused for what it is.
        for (to, group, why) in bad {
            match move_with(&lab.from, to, group, &keys) {
                Err(MoveError::Refused(said)) => assert!(said.contains(why), "{said}"),
                other => panic!("{to:?} {group}: {other:?}"),
            }
            unchanged();
        }
        let report = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
        assert_eq!(report.stage, Stage::Moved);
    }
}

/// A node that has the profile open holds its instance lock: the move
/// waits until it stops.
#[test]
fn a_move_waits_for_the_profiles_node_to_stop() {
    use std::os::fd::AsRawFd;
    let lab = lab();
    let keys = MapKeys::default();
    profile(&lab, &keys);
    let lock = crate::ipc::instance_lock_path(&crate::ipc::default_socket_path(&lab.from));
    let node = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock)
        .unwrap();
    // SAFETY: a file descriptor this test owns.
    assert_eq!(
        unsafe { libc::flock(node.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let why = refusal(&lab, &keys, SHARED, &lab.to);
    assert!(why.contains("node"), "{why}");
    drop(node);
    assert_eq!(
        move_with(&lab.from, &lab.to, SHARED, &keys).unwrap().stage,
        Stage::Moved
    );
}

/// Listing the keys opens the session store, read only; SQLite may leave
/// its side files beside a database in WAL mode. The copy has them too: an
/// undo finds the moved profile as it came.
#[test]
fn a_profile_with_a_session_store_moves_and_comes_back() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    {
        let db = rusqlite::Connection::open(
            lab.from
                .join(crate::indexed_session_store::INDEXED_SESSION_METADATA_FILE),
        )
        .unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE indexed_session_heads (record_key BLOB PRIMARY KEY);",
        )
        .unwrap();
        db.execute(
            "INSERT INTO indexed_session_heads VALUES (?1)",
            [vec![0xabu8; 32]],
        )
        .unwrap();
    }
    let before = listing_of(&lab.from);
    let report = move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(report.copied, items.len());
    assert!(same_tree(&lab.to, &lab.kept).unwrap());
    let report = undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(report.stage, Stage::Before);
    assert!(keys.in_group(SHARED).is_empty());
    let after: Vec<PathBuf> = listing_of(&lab.from)
        .into_iter()
        .filter(|p| !before.contains(p))
        .collect();
    assert!(
        after.iter().all(|p| {
            let name = p.file_name().unwrap().to_string_lossy();
            name.ends_with("-shm") || name.ends_with("-wal")
        }),
        "only SQLite's side files are new: {after:?}"
    );
}

/// Each step checks both places: a finish or an undo named for a place
/// below the group's folder other than the profile's changes nothing.
#[test]
fn every_step_checks_both_places() {
    let lab = lab();
    let keys = MapKeys::default();
    moved(&lab, &keys);
    let own = keys.in_group(OWN);
    let shared = keys.in_group(SHARED);
    let elsewhere = lab.group_root.join("Library/Application Support/Elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let outside = lab.home.join("Library/Other/RavenMoveLab");
    std::fs::create_dir_all(&outside).unwrap();
    for to in [&elsewhere, &outside] {
        for step in [finish_with, undo_with] {
            assert!(matches!(
                step(&lab.from, to, SHARED, &keys),
                Err(MoveError::Refused(_))
            ));
        }
    }
    assert_eq!(
        (keys.in_group(OWN), keys.in_group(SHARED)),
        (own.clone(), shared.clone())
    );
    assert!(exists(&lab.kept) && elsewhere.is_dir() && outside.is_dir());
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Moved);
    // A finish named for another old place would read "finished" from the
    // folders and take the moved profile's way back (its keys outside the
    // group) away.
    let other_from = lab.home.join("Library/Application Support/Other");
    assert!(matches!(
        finish_with(&other_from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert!(!exists(&other_from));
    // An undo named for another new place, beside which a copy lies, would
    // read "halfway", put the old folder back and take the moved profile's
    // keys out of the group.
    let beside = lab.group_root.join("Library/Application Support/Beside");
    std::fs::create_dir_all(beside.with_file_name("Beside.moving")).unwrap();
    assert!(matches!(
        undo_with(&lab.from, &beside, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
    assert!(exists(&lab.kept) && left_here(&lab.from).unwrap());
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Moved);
}

/// A finish removes no key the shared group does not stand for: the
/// history key missing there, or another identity there.
#[test]
fn finish_removes_no_key_the_group_does_not_have() {
    for kind in [Kind::HistKey, Kind::Identity] {
        let lab = lab();
        let keys = MapKeys::default();
        let items = moved(&lab, &keys);
        let item = items.iter().find(|i| i.kind == kind).unwrap();
        if kind == Kind::Identity {
            keys.put(SHARED, item, &[0xeeu8; 32]);
        } else {
            // Missing there, and the one kept outside is no key to copy
            // there again (damaged).
            keys.items.borrow_mut().remove(&(
                SHARED.into(),
                item.service.into(),
                item.account.clone(),
            ));
            keys.put(OWN, item, &[0x11u8; 31]);
        }
        let own = keys.in_group(OWN);
        assert!(
            matches!(
                finish_with(&lab.from, &lab.to, SHARED, &keys),
                Err(MoveError::Refused(_))
            ),
            "{kind:?}"
        );
        assert_eq!(keys.in_group(OWN), own, "{kind:?}");
        assert!(exists(&lab.kept), "{kind:?}");
    }
    // A history key the moved profile's node changed is its own: the old
    // copy outside goes.
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved(&lab, &keys);
    let hist = items.iter().find(|i| i.kind == Kind::HistKey).unwrap();
    keys.put(SHARED, hist, &[0x44u8; 32]);
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(report.removed, 4);
    assert_eq!(keys.value(SHARED, hist), Some(vec![0x44u8; 32]));
}

fn flock(path: &Path) -> std::fs::File {
    use std::os::fd::AsRawFd;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .unwrap();
    // SAFETY: a file descriptor this test owns.
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    file
}

/// The tunnel's node holds the moved profile's instance lock: no undo
/// meanwhile, and a halfway move does not end under it.
#[test]
fn the_node_on_the_moved_profile_holds_off_an_undo() {
    let lab = lab();
    let keys = MapKeys::default();
    moved(&lab, &keys);
    // Where this computer keeps it (on an iPhone: in the group's folder).
    let lock = crate::ipc::instance_lock_path(&crate::ipc::default_socket_path(&lab.to));
    let node = flock(&lock);
    let own = keys.in_group(OWN);
    let shared = keys.in_group(SHARED);
    match undo_with(&lab.from, &lab.to, SHARED, &keys) {
        Err(MoveError::Refused(why)) => assert!(why.contains("node"), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Moved);
    std::fs::rename(&lab.to, &lab.moving).unwrap();
    assert!(matches!(
        move_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Halfway);
    assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
    drop(node);
    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
}

/// One step at a time: while another holds the move's lock, every step is
/// refused, and nothing changes.
#[test]
fn one_step_of_a_move_runs_at_a_time() {
    let lab = lab();
    let keys = MapKeys::default();
    profile(&lab, &keys);
    let step = flock(&lab.group_root.join(".raven-profile-move.lock"));
    let own = keys.in_group(OWN);
    for run in [move_with, finish_with, undo_with] {
        match run(&lab.from, &lab.to, SHARED, &keys) {
            Err(MoveError::Refused(why)) => assert!(why.contains("another step"), "{why}"),
            other => panic!("not refused: {other:?}"),
        }
    }
    assert_eq!(keys.in_group(OWN), own);
    assert!(keys.in_group(SHARED).is_empty());
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Before);
    drop(step);
    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
}

/// Folders no move leaves (a profile made again in the old place beside a
/// moved one; a new place beside its own halfway copy): every step is
/// refused and nothing changes.
#[test]
fn folders_no_move_leaves_are_refused_by_every_step() {
    for case in 0..2 {
        let lab = lab();
        let keys = MapKeys::default();
        moved(&lab, &keys);
        if case == 0 {
            std::fs::remove_file(&lab.from).unwrap();
            std::fs::create_dir(&lab.from).unwrap();
        } else {
            std::fs::rename(&lab.to, &lab.moving).unwrap();
            std::fs::create_dir(&lab.to).unwrap();
        }
        let own = keys.in_group(OWN);
        let shared = keys.in_group(SHARED);
        let tree = listing_of(&lab.root);
        for run in [move_with, finish_with, undo_with] {
            assert!(
                matches!(
                    run(&lab.from, &lab.to, SHARED, &keys),
                    Err(MoveError::Refused(_))
                ),
                "case {case}"
            );
        }
        assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
        let now: Vec<PathBuf> = listing_of(&lab.root)
            .into_iter()
            .filter(|p| !p.ends_with(".raven-profile-move.lock"))
            .collect();
        let tree: Vec<PathBuf> = tree
            .into_iter()
            .filter(|p| !p.ends_with(".raven-profile-move.lock"))
            .collect();
        assert_eq!(now, tree, "case {case}");
    }
}

/// No identity is made or taken up in a profile of the group's folder that
/// no move put there: none where its folder is not, and none in a folder
/// without its records (it would find the app's own profile's keys by
/// their names). Its folder is not made either.
#[test]
fn no_identity_is_made_or_taken_up_in_the_groups_folder() {
    let lab = lab();
    let missing = lab.group_root.join("Library/Application Support/Never");
    for result in [
        crate::identity_store::load_identity(&missing).map(|_| ()),
        crate::identity_store::load_or_create_identity(&missing).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(crate::identity_store::IdentityStoreError::Continuity(_))
        ));
    }
    assert!(!exists(&missing));
    let bare = lab.group_root.join("Library/Application Support/Bare");
    std::fs::create_dir_all(&bare).unwrap();
    for result in [
        crate::identity_store::load_identity(&bare).map(|_| ()),
        crate::identity_store::load_or_create_identity(&bare).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(crate::identity_store::IdentityStoreError::Continuity(_))
        ));
    }
    // Nothing but the identity store's own lock was made there.
    let made: Vec<PathBuf> = listing_of(&bare)
        .into_iter()
        .filter(|p| !p.file_name().unwrap().to_string_lossy().contains("lock"))
        .collect();
    assert!(made.is_empty(), "{made:?}");
}

/// An engine's op on a profile in the group's folder holds the move's lock,
/// shared: none runs while a step does, none where the profile's folder is
/// not (and it makes none), and no step runs under one.
#[test]
fn an_op_on_a_group_profile_and_a_step_never_meet() {
    let lab = lab();
    let keys = MapKeys::default();
    // A profile in the app's container is not held this way.
    assert!(in_use(&lab.from).unwrap().is_none());
    // Not moved yet: no op runs on the new place, and none makes it.
    profile(&lab, &keys);
    assert!(matches!(in_use(&lab.to), Err(MoveError::Refused(_))));
    assert!(!exists(&lab.to));
    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    // Two ops at once; under them no step runs, and nothing changes.
    let (one, two) = (
        in_use(&lab.to).unwrap().unwrap(),
        in_use(&lab.to).unwrap().unwrap(),
    );
    let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
    for run in [move_with, finish_with, undo_with] {
        match run(&lab.from, &lab.to, SHARED, &keys) {
            Err(MoveError::Refused(why)) => assert!(why.contains("in use"), "{why}"),
            other => panic!("not refused: {other:?}"),
        }
    }
    assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Moved);
    drop((one, two));
    // While a step runs, no op begins.
    let step = flock(&lab.group_root.join(".raven-profile-move.lock"));
    match in_use(&lab.to) {
        Err(MoveError::Refused(why)) => assert!(why.contains("moved right now"), "{why}"),
        _ => panic!("an op began under a step"),
    }
    drop(step);
    // After an undo the folder is gone: no op, and it stays gone.
    undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert!(matches!(in_use(&lab.to), Err(MoveError::Refused(_))));
    assert!(!exists(&lab.to));
}

/// A step waits a moment for an op under way to end.
#[test]
fn a_step_waits_a_moment_for_an_op_to_end() {
    let lab = lab();
    let keys = MapKeys::default();
    moved(&lab, &keys);
    let op = in_use(&lab.to).unwrap().unwrap();
    let ends = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(op);
    });
    let report = undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!(report.stage, Stage::Before);
    ends.join().unwrap();
}

/// The mark is written beside the old place and renamed into it: what a
/// stop left beside it is in nobody's way, and the place itself never
/// holds half a mark.
#[test]
fn a_mark_that_stopped_half_written_is_made_again() {
    let lab = lab();
    let keys = MapKeys::default();
    profile(&lab, &keys);
    let beside = lab.from.with_file_name("RavenMoveLab.leaving");
    std::fs::write(&beside, b"Raven: this pro").unwrap();
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Before);
    move_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert!(left_here(&lab.from).unwrap() && !exists(&beside));
    // An undo takes away what a later stop left beside the place, too.
    std::fs::write(&beside, b"Raven").unwrap();
    undo_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert!(lab.from.is_dir() && !exists(&beside));
    // Half a mark in the place itself is no mark: nothing is taken for
    // moved on its word.
    let lab = self::lab();
    std::fs::remove_dir(&lab.from).unwrap();
    std::fs::write(&lab.from, &LEFT_HERE[..10]).unwrap();
    assert!(!left_here(&lab.from).unwrap() && !old_place_left(&lab.from));
    assert!(matches!(
        stage(&lab.from, &lab.to),
        Err(MoveError::Refused(_))
    ));
}

/// The shared group is an app group (its name begins with `group.`), and
/// the profile's keys outside it are in no other app group: a step named
/// for the app's own group as the shared one changes nothing.
#[test]
fn the_shared_group_is_an_app_group_and_no_other_is_touched() {
    let lab = lab();
    let keys = MapKeys::default();
    let items = moved(&lab, &keys);
    let (own, shared) = (keys.in_group(OWN), keys.in_group(SHARED));
    for group in [OWN, "group.", "group", "groupx.app.test"] {
        for run in [move_with, finish_with, undo_with] {
            match run(&lab.from, &lab.to, group, &keys) {
                Err(MoveError::Refused(why)) => {
                    assert!(why.contains("not an app group's"), "{group}: {why}")
                }
                other => panic!("{group} not refused: {other:?}"),
            }
        }
    }
    // A copy in another app group: neither finished nor moved over.
    keys.put("group.other.test", &items[1], &[9u8; 32]);
    assert!(matches!(
        finish_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    keys.items.borrow_mut().remove(&(
        "group.other.test".into(),
        items[1].service.into(),
        items[1].account.clone(),
    ));
    assert_eq!((keys.in_group(OWN), keys.in_group(SHARED)), (own, shared));
    assert!(exists(&lab.kept));
    let lab = self::lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    let own_copy = keys.value(OWN, &items[3]).unwrap();
    keys.items.borrow_mut().remove(&(
        OWN.into(),
        items[3].service.into(),
        items[3].account.clone(),
    ));
    keys.put("group.other.test", &items[3], &own_copy);
    let why = refusal(&lab, &keys, SHARED, &lab.to);
    assert!(why.contains("another app group"), "{why}");
}

/// A Raven passphrase set on the moved profile took its keys out of the
/// keychain into its vault: a finish then removes the copies left outside
/// the group (they are no longer behind the passphrase) and the kept
/// folder.
#[test]
fn finish_after_a_passphrase_removes_the_copies_left_outside() {
    let lab = lab();
    let keys = MapKeys::default();
    moved(&lab, &keys);
    let backend = crate::identity_store::IdentityStoreBackend::PassphraseVault;
    std::fs::write(
        lab.to.join("identity.backend"),
        format!("{}\n", backend.as_str()),
    )
    .unwrap();
    keys.items
        .borrow_mut()
        .retain(|(group, _, _), _| group != SHARED);
    // The identity's record alone is not enough: the keystore's must say
    // the vault too.
    let own = keys.in_group(OWN);
    assert!(matches!(
        finish_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert_eq!(keys.in_group(OWN), own);
    crate::keystore_select::switch_marker(&lab.to, true).unwrap();
    let report = finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert_eq!((report.stage, report.removed), (Stage::Finished, 4));
    assert!(keys.in_group(OWN).is_empty() && !exists(&lab.kept));
    // A record that names neither the keychain nor the vault: nothing goes.
    let lab = self::lab();
    let keys = MapKeys::default();
    moved(&lab, &keys);
    std::fs::remove_file(lab.to.join("identity.backend")).unwrap();
    let own = keys.in_group(OWN);
    assert!(matches!(
        finish_with(&lab.from, &lab.to, SHARED, &keys),
        Err(MoveError::Refused(_))
    ));
    assert_eq!(keys.in_group(OWN), own);
    assert!(exists(&lab.kept));
}

/// A session store that cannot be opened stops the step, and what is said
/// names no folder (SQLite's own words name the database's whole path).
#[test]
fn a_store_that_cannot_be_read_stops_the_step_and_names_no_folder() {
    let lab = lab();
    let keys = MapKeys::default();
    profile(&lab, &keys);
    // A store that cannot be opened at all (no leave to read it): SQLite's
    // own words then name its whole path. (An account that may read
    // everything cannot make one.)
    // SAFETY: no arguments, no state.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let store = lab
        .from
        .join(crate::indexed_session_store::INDEXED_SESSION_METADATA_FILE);
    std::fs::write(&store, b"not to be read").unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
    let own_words = crate::indexed_session_store::erase_record_keys(&lab.from).unwrap_err();
    assert!(
        own_words.contains("RavenMoveLab"),
        "this test needs an error that names the path: {own_words}"
    );
    match move_with(&lab.from, &lab.to, SHARED, &keys) {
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
    assert_eq!(stage(&lab.from, &lab.to).unwrap(), Stage::Before);
    assert!(!exists(&lab.moving) && keys.in_group(SHARED).is_empty());
}

/// A link or a file where one of the move's folders belongs, a hidden name
/// and places inside each other are refused, and a damaged identity key is
/// not moved.
#[test]
fn odd_places_and_a_damaged_key_are_refused() {
    for which in 0..3 {
        let lab = lab();
        let keys = MapKeys::default();
        profile(&lab, &keys);
        let odd = [&lab.kept, &lab.moving, &lab.to][which];
        if which == 0 {
            std::os::unix::fs::symlink(&lab.home, odd).unwrap();
        } else {
            std::fs::write(odd, b"x").unwrap();
        }
        for run in [move_with, finish_with, undo_with] {
            assert!(
                matches!(
                    run(&lab.from, &lab.to, SHARED, &keys),
                    Err(MoveError::Refused(_))
                ),
                "{which}"
            );
        }
        assert!(keys.in_group(SHARED).is_empty() && lab.from.is_dir());
    }
    let lab = lab();
    let keys = MapKeys::default();
    let items = profile(&lab, &keys);
    let hidden = lab
        .group_root
        .join("Library/Application Support/.RavenMoveLab");
    let inside = lab.from.join("inner");
    for to in [&hidden, &inside] {
        assert!(matches!(
            move_with(&lab.from, to, SHARED, &keys),
            Err(MoveError::Refused(_))
        ));
    }
    keys.put(OWN, &items[0], &[1u8; 31]);
    let why = refusal(&lab, &keys, SHARED, &lab.to);
    assert!(why.contains("damaged"), "{why}");
}

/// A finish lets go of the move's lock before it erases the kept folder:
/// the engine's calls on the moved profile do not wait for the erase. (Seen
/// here from the end: after a finish the lock is free and a call runs.)
#[test]
fn after_a_finish_the_moved_profile_is_in_use_at_once() {
    let lab = lab();
    let keys = MapKeys::default();
    moved(&lab, &keys);
    finish_with(&lab.from, &lab.to, SHARED, &keys).unwrap();
    assert!(in_use(&lab.to).unwrap().is_some());
    // The old place is left for good: by the mark alone now.
    assert!(old_place_left(&lab.from) && !exists(&lab.kept));
}

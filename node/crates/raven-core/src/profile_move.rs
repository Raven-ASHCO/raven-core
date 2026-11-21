//! Keep watch (iOS): a profile moved from the app's own container into the
//! folder of the app group the app shares with its tunnel, so that the
//! tunnel's node can open it (docs/IOS.md 8.2). Lab builds only for now
//! (raven-client's `profile.move`, debug builds).
//!
//! What moves: the profile's folder, copied file by file (each one synced
//! and read back) into a folder beside the new place (`<name>.moving`) and
//! then renamed into it; and its keychain items (the identity, the
//! chat-history key, each conversation's key, the key-exchange keys), each
//! copied from the access group it was made in (the app's own) into the
//! group the two programs share and read back equal. Nothing is sealed
//! again and no account changes: the profile binds alike in both places
//! (`paths::profile_binding_path`), so its keys are the same keys under the
//! same names. The old folder is kept, renamed (`<name>.kept`, which nothing
//! opens: it binds otherwise), and so are the items outside the group, until
//! [`finish`] removes them; until then [`undo`] puts everything back, as
//! long as the moved profile is still as it came (its node changed nothing).
//! Where the profile was, the move leaves a file of its own ([`LEFT_HERE`]):
//! no folder can be made where it lies, so nothing starts a new profile in
//! the old place, under the moved one's keychain names. An undo takes it
//! away; a finish leaves it.
//!
//! Every step but [`stage`] holds the move's lock in the group's folder
//! (one step at a time, whichever program runs it) and checks both places
//! first; a move and an undo also hold the profile's instance locks (no node
//! has it open meanwhile). An engine holds the move's lock too, shared, for
//! each of its ops on a profile in the group's folder ([`in_use`]): no step
//! runs under an op, no op under a step, and an op finds the folder there
//! or does not run (it would make the folder anew). No identity is made or
//! taken up in the group's folder without the profile's records, and the
//! tunnel's node takes its instance lock before it touches the profile
//! (`identity_store`, `paths::in_ios_app_group`, raven-node `embedded`).
//!
//! Each step can stop at any point (the app ends, the phone restarts) and is
//! then run again: it goes on from where the folders say it stopped
//! ([`stage`]):
//! - `from` there and `to` not: [`Stage::Before`] (a `.moving` copy that
//!   stopped is made again); "`from`" is its folder, and what a move leaves
//!   there is no folder;
//! - `from.kept` and `to.moving`, and neither `from` nor `to`:
//!   [`Stage::Halfway`], the old folder renamed and the new one not yet;
//! - `from.kept` and `to`: [`Stage::Moved`];
//! - `to` alone: [`Stage::Finished`].
//!
//! Anything else is refused, and so is: a profile with a Raven passphrase
//! (its keys are in its vault: not yet), one whose identity is not in the
//! iOS keychain, one a node has open (its instance lock), a new place that
//! is not in an app group's folder or not at the same place below it as the
//! old one below the container (it would bind otherwise), a key of the
//! profile in more than one group outside the shared one.
//!
//! Nothing here names a path, a key, an account or a group in what it says:
//! a group's name may hold the developer team's id.

pub use crate::profile_use::{old_place_left, InUse};
use crate::profile_use::{LEFT_HERE, MOVE_LOCK};
use crate::raven_passphrase::{profile_items, Item, Kind};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Where a move is, read from the folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Not moved: the profile is in its old place.
    Before,
    /// The old folder kept, the new one not yet in its place.
    Halfway,
    /// Moved: the new folder in its place, the old one kept.
    Moved,
    /// The new folder only.
    Finished,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Before => "before",
            Stage::Halfway => "halfway",
            Stage::Moved => "moved",
            Stage::Finished => "finished",
        }
    }
}

/// What a step did, in numbers only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Where the move is after the step.
    pub stage: Stage,
    /// Files copied, and their bytes.
    pub files: u64,
    pub bytes: u64,
    /// Keys copied into the shared group, keys found there already (the
    /// same value), keys removed.
    pub copied: usize,
    pub already: usize,
    pub removed: usize,
}

impl Report {
    fn at(stage: Stage) -> Self {
        Self {
            stage,
            files: 0,
            bytes: 0,
            copied: 0,
            already: 0,
            removed: 0,
        }
    }
}

/// Why a step did not end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveError {
    /// Nothing of the profile was changed (a copy of it this step began is
    /// removed or made again next time).
    Refused(String),
    /// The step stopped part way: run it again, it goes on from there.
    Stopped(String),
}

impl std::fmt::Display for MoveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MoveError::Refused(why) | MoveError::Stopped(why) => f.write_str(why),
        }
    }
}

fn refused(why: &str) -> MoveError {
    MoveError::Refused(why.to_owned())
}

fn stopped(what: &str, e: impl std::fmt::Display) -> MoveError {
    MoveError::Stopped(format!("{what} ({e})"))
}

/// The keychain as the move uses it: each call names the access group it
/// reads or changes (iOS: `crate::apple_keychain`; tests: a map). A
/// method's error says what failed, never which item or group.
pub(crate) trait Keys {
    /// The access group of every item of `service` and `account`, in all
    /// the groups this program has. No value is read.
    fn groups(&self, service: &str, account: &str) -> Result<Vec<String>, String>;
    /// The value in `group`; `None` when that group has none.
    fn get(
        &self,
        group: &str,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    /// Add-only, in `group`.
    fn add(&self, group: &str, service: &str, account: &str, value: &[u8]) -> Result<(), String>;
    /// `Ok(true)` when `group` had it.
    fn delete(&self, group: &str, service: &str, account: &str) -> Result<bool, String>;
    /// The account of every item of `service`, in all the groups.
    fn accounts(&self, service: &str) -> Result<Vec<String>, String>;
}

// ── The steps ───────────────────────────────────────────────────────────────

/// Where the move of the profile at `from` to `to` is.
pub fn stage(from: &Path, to: &Path) -> Result<Stage, MoveError> {
    stage_of(&places(from, to)?)
}

/// Moves the profile at `from` (in the app's container) to `to` (the same
/// place below the folder of an app group), its keys into the keychain
/// access group `group` (that app group's name). Run again after a stop, it
/// goes on; on a moved profile it does nothing.
#[cfg(target_os = "ios")]
pub fn move_profile(from: &Path, to: &Path, group: &str) -> Result<Report, MoveError> {
    move_with(from, to, group, &ios::Keychain)
}

/// Removes what a move kept (the old folder, the items outside `group`).
/// After it there is no way back.
#[cfg(target_os = "ios")]
pub fn finish(from: &Path, to: &Path, group: &str) -> Result<Report, MoveError> {
    finish_with(from, to, group, &ios::Keychain)
}

/// Puts the profile back in its old place, while the moved one is as it
/// came; before that, takes back what a move that stopped had done.
#[cfg(target_os = "ios")]
pub fn undo(from: &Path, to: &Path, group: &str) -> Result<Report, MoveError> {
    undo_with(from, to, group, &ios::Keychain)
}

pub(crate) fn move_with(
    from: &Path,
    to: &Path,
    group: &str,
    keys: &dyn Keys,
) -> Result<Report, MoveError> {
    let places = places(from, to)?;
    let group = shared_group(group)?;
    check_places(&places)?;
    let _step = hold_move(&places)?;
    match stage_of(&places)? {
        Stage::Before => {}
        Stage::Halfway => {
            let _held = hold(&[&places.from, &places.to])?;
            // Taken again under the locks: another step may have run.
            if stage_of(&places)? != Stage::Halfway {
                return Err(refused(
                    "another step changed the folders meanwhile: run this again",
                ));
            }
            leave_word(&places.from)?;
            rename(&places.moving, &places.to)?;
            return Ok(Report::at(Stage::Moved));
        }
        done => return Ok(Report::at(done)),
    }
    check_profile(&places)?;
    let _held = hold(&[&places.from, &places.to])?;
    if stage_of(&places)? != Stage::Before {
        return Err(refused(
            "another step changed the folders meanwhile: run this again",
        ));
    }
    let mut report = Report::at(Stage::Before);
    // The keys first: listing them opens the session store (read only),
    // which may leave SQLite's side files beside it; made before the copy,
    // the copy has them too, and an undo finds the two folders alike.
    let items = items(&places.from, keys)?;
    // A copy that stopped is made again from the start.
    if there(&places.moving)? {
        std::fs::remove_dir_all(&places.moving)
            .map_err(|e| stopped("an earlier copy could not be removed", e))?;
    }
    if let Err(e) = copy_tree(&places.from, &places.moving, &mut report) {
        let _ = std::fs::remove_dir_all(&places.moving);
        return Err(e);
    }
    sync_dir(&parent_of(&places.moving)?)?;
    if let Err(e) = copy_keys(&items, group, keys, &mut report) {
        // A refusal changed nothing: its copy goes too.
        if matches!(e, MoveError::Refused(_)) {
            let _ = std::fs::remove_dir_all(&places.moving);
        }
        return Err(e);
    }
    // The old folder kept and its place marked, then the new one in its
    // place: each rename is one step a stop cannot split, and each state
    // between is a stage (a mark a stop left out is left at the next run).
    rename(&places.from, &places.kept)?;
    leave_word(&places.from)?;
    rename(&places.moving, &places.to)?;
    report.stage = Stage::Moved;
    Ok(report)
}

pub(crate) fn finish_with(
    from: &Path,
    to: &Path,
    group: &str,
    keys: &dyn Keys,
) -> Result<Report, MoveError> {
    let places = places(from, to)?;
    let group = shared_group(group)?;
    check_places(&places)?;
    let step = hold_move(&places)?;
    match stage_of(&places)? {
        Stage::Moved | Stage::Finished => {}
        Stage::Before | Stage::Halfway => {
            return Err(refused("the profile is not moved yet: nothing was removed"))
        }
    }
    // The moved profile may be open in the tunnel meanwhile: nothing of it
    // is touched, only what lies outside it.
    let items = items(&places.to, keys)?;
    // A Raven passphrase set on the moved profile took its keys out of the
    // keychain into its vault: the group has none of them any more, and the
    // copies outside are what is left to remove.
    let in_vault =
        {
            use crate::identity_store::IdentityStoreBackend;
            match crate::identity_store::recorded_identity_backend(&places.to) {
                Ok(Some(IdentityStoreBackend::IosKeychain)) => false,
                Ok(Some(IdentityStoreBackend::PassphraseVault))
                    if crate::keystore_select::has_passphrase(&places.to) == Ok(true) =>
                {
                    true
                }
                _ => return Err(refused(
                    "the moved profile's identity record could not be read: nothing was removed",
                )),
            }
        };
    if !in_vault {
        let identity = items
            .iter()
            .find(|item| item.kind == Kind::Identity)
            .ok_or_else(|| refused("the moved profile has no identity key: nothing was removed"))?;
        let groups = keys
            .groups(identity.service, &identity.account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        if !groups.iter().any(|g| g == group) {
            return Err(refused(
                "the moved profile's identity key is not in the shared group: nothing was \
                 removed",
            ));
        }
    }
    // Every item is looked at first: a refusal comes before anything goes.
    // The identity never changes, and the history key is the moved
    // profile's own: a copy outside goes only when the group has the one
    // (the same identity) it stands for.
    let mut plan = Vec::with_capacity(items.len());
    for item in &items {
        let outside = outside_groups(keys, item, group)?;
        if outside.is_empty() {
            continue;
        }
        if outside.iter().any(|g| is_app_group(g)) {
            return Err(refused(
                "a key of this profile is in another app group: nothing was removed",
            ));
        }
        if !in_vault && matches!(item.kind, Kind::Identity | Kind::HistKey) {
            let read = |g: &str| {
                keys.get(g, item.service, &item.account)
                    .map_err(|e| stopped("a key could not be read", e))
            };
            let Some(shared) = read(group)? else {
                return Err(refused(
                    "a key of the moved profile is not in the shared group: nothing was removed",
                ));
            };
            for g in &outside {
                let differs = read(g)?.is_some_and(|there| there[..] != shared[..]);
                if item.kind == Kind::Identity && differs {
                    return Err(refused(
                        "the identity key in the shared group differs from its copy outside: \
                         nothing was removed",
                    ));
                }
            }
        }
        plan.push((item, outside));
    }
    let mut report = Report::at(Stage::Moved);
    leave_word(&places.from)?;
    // Every copy outside the group goes: what the moved profile has is in
    // the group (a key its node ended there is ended outside too).
    for (item, outside) in plan {
        for g in outside {
            if keys
                .delete(&g, item.service, &item.account)
                .map_err(|e| stopped("a key outside the shared group could not be removed", e))?
            {
                report.removed += 1;
            }
        }
    }
    // The group's part is done (an undo finds the keys outside gone and is
    // refused): the engine's calls on the moved profile need not wait for
    // the kept folder's erase, which is in the app's own container.
    drop(step);
    if there(&places.kept)? {
        remove_tree(&places.kept)?;
        sync_dir(&parent_of(&places.kept)?)?;
    }
    report.stage = Stage::Finished;
    Ok(report)
}

pub(crate) fn undo_with(
    from: &Path,
    to: &Path,
    group: &str,
    keys: &dyn Keys,
) -> Result<Report, MoveError> {
    let places = places(from, to)?;
    let group = shared_group(group)?;
    check_places(&places)?;
    let _step = hold_move(&places)?;
    let _held = hold(&[&places.from, &places.to])?;
    let mut report = Report::at(Stage::Before);
    match stage_of(&places)? {
        Stage::Finished => {
            return Err(refused("the move was finished: there is no way back"));
        }
        Stage::Moved => {
            if !as_it_came(&places, group, keys)? {
                return Err(refused(
                    "the moved profile was used since it came: undo would lose that; nothing \
                     was changed",
                ));
            }
            // Out of the tunnel's reach first: the state is then Halfway.
            rename(&places.to, &places.moving)?;
            take_word(&places.from)?;
            rename(&places.kept, &places.from)?;
        }
        Stage::Halfway => {
            take_word(&places.from)?;
            rename(&places.kept, &places.from)?;
        }
        Stage::Before => {}
    }
    // The old profile is in its place: the group's copies of its keys go
    // (one with no copy outside is left), then the new folder's copy.
    for item in &items(&places.from, keys)? {
        let groups = keys
            .groups(item.service, &item.account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        let outside = groups.iter().any(|g| g != group);
        if outside
            && groups.iter().any(|g| g == group)
            && keys
                .delete(group, item.service, &item.account)
                .map_err(|e| stopped("a key in the shared group could not be removed", e))?
        {
            report.removed += 1;
        }
    }
    if there(&places.moving)? {
        std::fs::remove_dir_all(&places.moving)
            .map_err(|e| stopped("the new folder's copy could not be removed", e))?;
        sync_dir(&parent_of(&places.moving)?)?;
    }
    // What a mark that stopped half written left beside the old place.
    if let Some(beside) = beside_of(&places.from) {
        if std::fs::symlink_metadata(&beside).is_ok_and(|m| m.is_file()) {
            let _ = std::fs::remove_file(&beside);
        }
    }
    Ok(report)
}

// ── The places and their stage ──────────────────────────────────────────────

struct Places {
    from: PathBuf,
    kept: PathBuf,
    to: PathBuf,
    moving: PathBuf,
}

/// The four folders of a move: each in its canonical parent (which must
/// exist), under a plain name.
fn places(from: &Path, to: &Path) -> Result<Places, MoveError> {
    let place = |path: &Path, which: &str| -> Result<(PathBuf, String), MoveError> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && !n.starts_with('.'))
            .ok_or_else(|| MoveError::Refused(format!("the {which} place has no plain name")))?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| MoveError::Refused(format!("the {which} place has no folder")))?;
        let parent = std::fs::canonicalize(parent).map_err(|_| {
            MoveError::Refused(format!("the folder of the {which} place is missing"))
        })?;
        Ok((parent, name.to_owned()))
    };
    let (from_parent, from_name) = place(from, "old")?;
    let (to_parent, to_name) = place(to, "new")?;
    let from = from_parent.join(&from_name);
    let to = to_parent.join(&to_name);
    if from.starts_with(&to) || to.starts_with(&from) {
        return Err(refused("the old and the new place overlap"));
    }
    Ok(Places {
        kept: from_parent.join(format!("{from_name}.kept")),
        moving: to_parent.join(format!("{to_name}.moving")),
        from,
        to,
    })
}

fn stage_of(p: &Places) -> Result<Stage, MoveError> {
    match (
        from_there(&p.from)?,
        there(&p.kept)?,
        there(&p.moving)?,
        there(&p.to)?,
    ) {
        (true, false, _, false) => Ok(Stage::Before),
        (false, true, true, false) => Ok(Stage::Halfway),
        (false, true, false, true) => Ok(Stage::Moved),
        (false, false, false, true) => Ok(Stage::Finished),
        (false, false, false, false) => Err(refused("there is no profile at either place")),
        _ => Err(refused(
            "the folders are not as a move leaves them: nothing was changed",
        )),
    }
}

/// Whether a folder is at `path` (a file or a link there is refused).
fn there(path: &Path) -> Result<bool, MoveError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(refused(
            "a file or a link is where a profile's folder belongs: nothing was changed",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(stopped("a folder could not be looked at", e)),
    }
}

/// Whether the profile's folder is in its old place `path`: what a move
/// leaves there ([`LEFT_HERE`]) is no folder.
fn from_there(path: &Path) -> Result<bool, MoveError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(meta) if meta.is_file() && left_here(path)? => Ok(false),
        Ok(_) => Err(refused(
            "a file or a link is where a profile's folder belongs: nothing was changed",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(stopped("a folder could not be looked at", e)),
    }
}

/// Whether the regular file at `path` is what a move leaves
/// (`profile_use::LEFT_HERE`).
fn left_here(path: &Path) -> Result<bool, MoveError> {
    crate::profile_use::left_here(path).map_err(|e| stopped("a file could not be looked at", e))
}

/// Leaves [`LEFT_HERE`] in the old place (the profile's folder is not
/// there), unless it lies there already.
fn leave_word(from: &Path) -> Result<(), MoveError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if from_there(from)? {
        return Err(refused("the profile is still in its old place"));
    }
    if std::fs::symlink_metadata(from).is_ok() {
        return Ok(());
    }
    // Written beside the place and renamed into it: the place holds the
    // whole mark or nothing, whenever this stops.
    let Some(beside) = beside_of(from) else {
        return Err(refused("the old place has no plain name"));
    };
    let marked = |e: std::io::Error| stopped("the old place could not be marked", e);
    if std::fs::symlink_metadata(&beside).is_ok() {
        std::fs::remove_file(&beside).map_err(marked)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&beside)
        .map_err(marked)?;
    file.write_all(LEFT_HERE)
        .and_then(|()| file.sync_all())
        .map_err(marked)?;
    std::fs::rename(&beside, from).map_err(marked)?;
    sync_dir(&parent_of(from)?)
}

/// Where the mark is written before it is renamed into the old place
/// `from`: `<name>.leaving` beside it.
fn beside_of(from: &Path) -> Option<PathBuf> {
    let name = from.file_name().and_then(|n| n.to_str())?;
    Some(from.with_file_name(format!("{name}.leaving")))
}

/// Takes [`LEFT_HERE`] away from the old place (an undo puts the folder
/// back there).
fn take_word(from: &Path) -> Result<(), MoveError> {
    match std::fs::symlink_metadata(from) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(meta) if meta.is_file() && left_here(from)? => {
            std::fs::remove_file(from)
                .map_err(|e| stopped("the old place's mark could not be removed", e))?;
            sync_dir(&parent_of(from)?)
        }
        Ok(_) => Err(refused(
            "something other than a move's mark is in the old place: nothing was changed",
        )),
        Err(e) => Err(stopped("a folder could not be looked at", e)),
    }
}

/// Whether nothing of a move is at either place: the profile in its old
/// place, or no profile at all. `None`: the places cannot be told (a
/// folder they should lie in is missing).
pub fn untouched(from: &Path, to: &Path) -> Option<bool> {
    let p = places(from, to).ok()?;
    let absent = |path: &Path| matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    Some(
        matches!(stage_of(&p), Ok(Stage::Before))
            || [&p.from, &p.kept, &p.moving, &p.to]
                .into_iter()
                .all(|x| absent(x)),
    )
}

/// An engine's call begins on the profile at `data_dir`. In an app group's
/// folder it holds the move's lock, shared, until what this returns is
/// dropped, and the profile's folder is there: no step of a move renames it
/// meanwhile (`profile_use::in_use_under`). Refused while a step runs past
/// a moment's wait, and where the folder is not (the profile went back, or
/// never came): the call must not run, it would make the folder anew.
/// `Ok(None)`: not a profile in an app group's folder.
pub fn in_use(data_dir: &Path) -> Result<Option<InUse>, MoveError> {
    use crate::profile_use::NotNow;
    let Some(root) = crate::paths::ios_app_group_root(data_dir) else {
        return Ok(None);
    };
    match crate::profile_use::in_use_under(&root, data_dir, crate::profile_use::CALL_WAIT) {
        Ok(held) => Ok(Some(held)),
        Err(NotNow::Lock) => Err(MoveError::Stopped(NotNow::Lock.words().into())),
        Err(NotNow::NotReadable) => Err(MoveError::Stopped(NotNow::NotReadable.words().into())),
        Err(why) => Err(refused(why.words())),
    }
}

/// `group` as the name of the keychain access group an app shares with
/// its extensions, exactly: an app group's name (it begins with `group.`).
fn shared_group(group: &str) -> Result<&str, MoveError> {
    match crate::apple_keychain::access_group_from(Some(group)) {
        Some(clean) if clean == group && is_app_group(group) => Ok(group),
        _ => Err(refused("the shared group's name is not an app group's")),
    }
}

/// An app group's name, which is also its keychain access group.
fn is_app_group(group: &str) -> bool {
    group.len() > "group.".len() && group.starts_with("group.")
}

/// What every step needs of the two places: the new one in an app group's
/// folder, the old one not, and both binding alike.
fn check_places(p: &Places) -> Result<(), MoveError> {
    if crate::paths::app_group_root(&p.to).is_none() {
        return Err(refused("the new place is not in an app group's folder"));
    }
    if crate::paths::app_group_root(&p.from).is_some() {
        return Err(refused("the profile is in an app group's folder already"));
    }
    if crate::paths::profile_binding_path(&p.from) != crate::paths::profile_binding_path(&p.to) {
        return Err(refused(
            "the new place is not at the same place below the group's folder as the profile \
             below the app's: its keys would not open there",
        ));
    }
    Ok(())
}

/// What a move needs of the profile.
fn check_profile(p: &Places) -> Result<(), MoveError> {
    use crate::identity_store::IdentityStoreBackend;
    match crate::identity_store::recorded_identity_backend(&p.from) {
        Ok(Some(IdentityStoreBackend::IosKeychain)) => {}
        Ok(Some(IdentityStoreBackend::PassphraseVault)) => {
            return Err(refused(
                "this profile has a Raven passphrase: its keys are in its vault, and their move \
                 is not built yet",
            ))
        }
        Ok(Some(_)) => {
            return Err(refused(
                "this profile's identity is not in the iOS keychain",
            ))
        }
        Ok(None) => return Err(refused("this profile has no identity yet")),
        Err(_) => return Err(refused("this profile's identity record could not be read")),
    }
    match crate::keystore_select::has_passphrase(&p.from) {
        Ok(false) => Ok(()),
        Ok(true) => Err(refused(
            "this profile has a Raven passphrase: its keys are in its vault, and their move is \
             not built yet",
        )),
        Err(_) => Err(refused(
            "whether this profile has a passphrase could not be read",
        )),
    }
}

// ── The instance locks ──────────────────────────────────────────────────────

/// The instance locks of the profiles at `dirs` (`ipc::instance_lock_path`,
/// the lock raven-node holds while it serves one), held while it lives. A
/// lock whose folder is not there yet is no node's.
struct Held(#[allow(dead_code)] Vec<std::fs::File>);

fn hold(dirs: &[&Path]) -> Result<Held, MoveError> {
    let mut held = Vec::new();
    for dir in dirs {
        let lock = crate::ipc::instance_lock_path(&crate::ipc::default_socket_path(dir));
        if !lock.parent().is_some_and(Path::is_dir) {
            continue;
        }
        held.push(lock_file(
            &lock,
            "a Raven node has this profile open: stop it first, then run this again",
        )?);
    }
    Ok(Held(held))
}

/// How long a step waits for the ops under way on the profile ([`in_use`];
/// each holds the lock for its own length, most for a moment).
const STEP_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The lock of the move itself, in the app group's folder: held by every
/// step but [`stage`] while it runs, so that one step runs at a time and
/// none under an engine's op on the profile ([`in_use`]).
fn hold_move(p: &Places) -> Result<Held, MoveError> {
    use std::os::fd::AsRawFd;
    let root = crate::paths::app_group_root(&p.to)
        .ok_or_else(|| refused("the new place is not in an app group's folder"))?;
    let file = open_lock(&root.join(MOVE_LOCK))?;
    let until = std::time::Instant::now() + STEP_WAIT;
    loop {
        // SAFETY: a file descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Held(vec![file]));
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::WouldBlock {
            return Err(stopped("a lock could not be taken", e));
        }
        if std::time::Instant::now() >= until {
            return Err(refused(
                "another step of this move runs, or the profile is in use: run this again",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// The lock file at `path`, made 0600 when missing, not yet locked.
fn open_lock(path: &Path) -> Result<std::fs::File, MoveError> {
    crate::profile_use::open_lock(path).map_err(|e| stopped("a lock could not be opened", e))
}

/// The lock file at `path`, locked; `busy`: what a lock another holds says.
fn lock_file(path: &Path, busy: &str) -> Result<std::fs::File, MoveError> {
    use std::os::fd::AsRawFd;
    let file = open_lock(path)?;
    // SAFETY: a file descriptor this function owns.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.kind() == std::io::ErrorKind::WouldBlock {
            refused(busy)
        } else {
            stopped("a lock could not be taken", e)
        });
    }
    Ok(file)
}

// ── The files ───────────────────────────────────────────────────────────────

/// Copies the folder `from` into `into` (made here): its folders and
/// regular files, each file synced and read back, then each folder synced.
/// A socket (a node's endpoint) is left out; a link stops the copy.
fn copy_tree(from: &Path, into: &Path, report: &mut Report) -> Result<(), MoveError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(into)
        .map_err(|e| stopped("a folder of the copy could not be made", e))?;
    for (name, kind) in listing(from)? {
        let (src, dst) = (from.join(&name), into.join(&name));
        match kind {
            Entry::Folder => copy_tree(&src, &dst, report)?,
            Entry::File => {
                let bytes = std::fs::copy(&src, &dst)
                    .map_err(|e| stopped("a file could not be copied", e))?;
                std::fs::File::open(&dst)
                    .and_then(|f| f.sync_all())
                    .map_err(|e| stopped("a copied file could not be synced", e))?;
                if !same_bytes(&src, &dst)? {
                    return Err(MoveError::Stopped(
                        "a copied file differs from the profile's".into(),
                    ));
                }
                report.files += 1;
                report.bytes += bytes;
            }
            Entry::Other => {}
        }
    }
    sync_dir(into)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Entry {
    Folder,
    File,
    /// A socket, a pipe or a device: never copied, never compared.
    Other,
}

/// The entries of the folder `dir`, by name; a link is refused.
fn listing(dir: &Path) -> Result<Vec<(std::ffi::OsString, Entry)>, MoveError> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| stopped("a folder could not be read", e))? {
        let entry = entry.map_err(|e| stopped("a folder could not be read", e))?;
        let kind = entry
            .file_type()
            .map_err(|e| stopped("a file could not be looked at", e))?;
        let kind = if kind.is_symlink() {
            return Err(refused("the profile holds a link: it is not moved"));
        } else if kind.is_dir() {
            Entry::Folder
        } else if kind.is_file() {
            Entry::File
        } else {
            Entry::Other
        };
        entries.push((entry.file_name(), kind));
    }
    entries.sort();
    Ok(entries)
}

/// Whether the two files hold the same bytes.
fn same_bytes(a: &Path, b: &Path) -> Result<bool, MoveError> {
    use std::io::Read;
    let open =
        |p: &Path| std::fs::File::open(p).map_err(|e| stopped("a file could not be read", e));
    let (mut fa, mut fb) = (open(a)?, open(b)?);
    let (mut ba, mut bb) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
    loop {
        let na = read_full(&mut fa, &mut ba)?;
        let nb = read_full(&mut fb, &mut bb)?;
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
    }

    fn read_full(f: &mut std::fs::File, buf: &mut [u8]) -> Result<usize, MoveError> {
        let mut n = 0;
        while n < buf.len() {
            match f.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(stopped("a file could not be read", e)),
            }
        }
        Ok(n)
    }
}

/// Whether the two folders hold the same folders and the same bytes (what
/// a copy leaves out is not compared).
fn same_tree(a: &Path, b: &Path) -> Result<bool, MoveError> {
    let (la, lb) = (listing(a)?, listing(b)?);
    let kept = |l: Vec<(std::ffi::OsString, Entry)>| -> Vec<(std::ffi::OsString, Entry)> {
        l.into_iter().filter(|(_, k)| *k != Entry::Other).collect()
    };
    let (la, lb) = (kept(la), kept(lb));
    if la != lb {
        return Ok(false);
    }
    for (name, kind) in la {
        let same = match kind {
            Entry::Folder => same_tree(&a.join(&name), &b.join(&name))?,
            Entry::File => same_bytes(&a.join(&name), &b.join(&name))?,
            Entry::Other => true,
        };
        if !same {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Removes the folder `dir` and all in it, each file overwritten first (as
/// an erase does; best effort on flash).
fn remove_tree(dir: &Path) -> Result<(), MoveError> {
    for entry in
        std::fs::read_dir(dir).map_err(|e| stopped("a kept folder could not be read", e))?
    {
        let entry = entry.map_err(|e| stopped("a kept folder could not be read", e))?;
        let path = entry.path();
        let is_dir = entry
            .file_type()
            .map_err(|e| stopped("a kept file could not be looked at", e))?
            .is_dir();
        if is_dir {
            remove_tree(&path)?;
        } else {
            crate::erase::remove_file(&path, true)
                .map_err(|e| stopped("a kept file could not be removed", e))?;
        }
    }
    std::fs::remove_dir(dir).map_err(|e| stopped("a kept folder could not be removed", e))
}

fn rename(from: &Path, to: &Path) -> Result<(), MoveError> {
    std::fs::rename(from, to).map_err(|e| stopped("a folder could not be renamed", e))?;
    sync_dir(&parent_of(from)?)?;
    if parent_of(from)? != parent_of(to)? {
        sync_dir(&parent_of(to)?)?;
    }
    Ok(())
}

fn parent_of(path: &Path) -> Result<PathBuf, MoveError> {
    path.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| refused("a place has no folder"))
}

fn sync_dir(dir: &Path) -> Result<(), MoveError> {
    std::fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| stopped("a folder could not be synced", e))
}

// ── The keys ────────────────────────────────────────────────────────────────

/// Every keychain item of the profile at `dir` (`raven_passphrase`'s list:
/// the identity, the history key, each conversation the session store
/// lists and each item in its namespace in any group, the prekey state).
fn items(dir: &Path, keys: &dyn Keys) -> Result<Vec<Item>, MoveError> {
    // Not the store's own words: SQLite names the database's whole path
    // when it cannot open it.
    profile_items(dir, &|service| keys.accounts(service))
        .map_err(|_| MoveError::Stopped("the profile's keys could not be listed".into()))
}

/// The groups other than `group` that hold `item`.
fn outside_groups(keys: &dyn Keys, item: &Item, group: &str) -> Result<Vec<String>, MoveError> {
    Ok(keys
        .groups(item.service, &item.account)
        .map_err(|e| stopped("the keychain could not be searched", e))?
        .into_iter()
        .filter(|g| g != group)
        .collect())
}

/// The identity seed and the history key are 32 bytes.
fn well_sized(item: &Item, value: &[u8]) -> Result<(), MoveError> {
    if matches!(item.kind, Kind::Identity | Kind::HistKey) && value.len() != 32 {
        return Err(refused(
            "a key of this profile is damaged: nothing was moved",
        ));
    }
    Ok(())
}

/// What [`copy_keys`] does with one item.
enum KeyStep<'a> {
    /// Copy the value read from the item's group into the shared one
    /// (`replace`: the shared group's copy differs and goes first).
    Copy {
        item: &'a Item,
        value: Zeroizing<Vec<u8>>,
        replace: bool,
    },
    /// The shared group has the same value already.
    Already,
    /// A copy in the shared group whose key the profile no longer has.
    Drop(&'a Item),
}

/// Copies each item into `group` and reads it back. Every item is looked at
/// first, so that a refusal comes before anything changes. The profile is
/// in its old place and the new one is not there, so nothing opens the
/// group's copies: one an earlier move that stopped left is made again from
/// the profile's own when that changed since, or removed (a conversation's,
/// or the prekey state's) when the profile has none outside any more.
fn copy_keys(
    items: &[Item],
    group: &str,
    keys: &dyn Keys,
    report: &mut Report,
) -> Result<(), MoveError> {
    let mut steps = Vec::with_capacity(items.len());
    for item in items {
        let groups = keys
            .groups(item.service, &item.account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        let inside = groups.iter().any(|g| g == group);
        let outside: Vec<&String> = groups.iter().filter(|g| *g != group).collect();
        let source = match (outside.as_slice(), inside) {
            ([one], _) if is_app_group(one) => {
                return Err(refused(
                    "a key of this profile is in another app group: nothing was moved",
                ))
            }
            ([one], _) => one.as_str(),
            ([], false) if item.kind == Kind::Identity => {
                return Err(refused(
                    "this profile's identity key is not in the keychain: nothing was moved",
                ))
            }
            ([], false) => continue,
            ([], true) if matches!(item.kind, Kind::Identity | Kind::HistKey) => {
                return Err(refused(
                    "a key of this profile is in the shared group only: nothing was moved",
                ))
            }
            ([], true) => {
                steps.push(KeyStep::Drop(item));
                continue;
            }
            _ => {
                return Err(refused(
                    "a key of this profile is in more than one access group: nothing was moved",
                ))
            }
        };
        let read = |g: &str| {
            keys.get(g, item.service, &item.account)
                .map_err(|e| stopped("a key could not be read", e))
        };
        let value = read(source)?.ok_or_else(|| {
            MoveError::Stopped("a key went while it was read: run this again".into())
        })?;
        well_sized(item, &value)?;
        let same = inside && read(group)?.is_some_and(|there| there[..] == value[..]);
        steps.push(if same {
            KeyStep::Already
        } else {
            KeyStep::Copy {
                item,
                value,
                replace: inside,
            }
        });
    }
    for step in steps {
        match step {
            KeyStep::Already => report.already += 1,
            KeyStep::Drop(item) => {
                if keys
                    .delete(group, item.service, &item.account)
                    .map_err(|e| stopped("a key in the shared group could not be removed", e))?
                {
                    report.removed += 1;
                }
            }
            KeyStep::Copy {
                item,
                value,
                replace,
            } => {
                if replace {
                    keys.delete(group, item.service, &item.account)
                        .map_err(|e| {
                            stopped("a key in the shared group could not be removed", e)
                        })?;
                }
                keys.add(group, item.service, &item.account, &value)
                    .map_err(|e| stopped("a key could not be copied into the shared group", e))?;
                let back = keys
                    .get(group, item.service, &item.account)
                    .map_err(|e| stopped("a key could not be read", e))?;
                if !back.is_some_and(|back| back[..] == value[..]) {
                    return Err(MoveError::Stopped(
                        "a key read back from the shared group differs: run this again".into(),
                    ));
                }
                report.copied += 1;
            }
        }
    }
    Ok(())
}

/// Whether the moved profile is still as it came: its folder the same as
/// the kept one, and each of its keys in the group the same as its copy
/// outside (a key on one side only is a change).
fn as_it_came(p: &Places, group: &str, keys: &dyn Keys) -> Result<bool, MoveError> {
    if !same_tree(&p.to, &p.kept)? {
        return Ok(false);
    }
    for item in &items(&p.to, keys)? {
        let groups = keys
            .groups(item.service, &item.account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        let outside: Vec<&String> = groups.iter().filter(|g| *g != group).collect();
        let inside = groups.iter().any(|g| g == group);
        match (outside.as_slice(), inside) {
            ([], false) => continue,
            ([one], true) => {
                let read = |g: &str| {
                    keys.get(g, item.service, &item.account)
                        .map_err(|e| stopped("a key could not be read", e))
                };
                let (a, b) = (read(one)?, read(group)?);
                if a.as_deref().map(|v| &v[..]) != b.as_deref().map(|v| &v[..]) || a.is_none() {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

// ── iOS ─────────────────────────────────────────────────────────────────────

#[cfg(target_os = "ios")]
mod ios {
    use super::Keys;
    use zeroize::Zeroizing;

    /// errSecItemNotFound: the only status that proves no such item (before
    /// the first unlock after a restart every call fails with
    /// errSecInteractionNotAllowed, -25308: the step stops).
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25_300;

    /// The data-protection keychain, each call in the group it names.
    pub(super) struct Keychain;

    impl Keys for Keychain {
        fn groups(&self, service: &str, account: &str) -> Result<Vec<String>, String> {
            crate::apple_keychain::groups_of(service, account)
                .map_err(|e| format!("keychain search failed: {e}"))
        }

        fn get(
            &self,
            group: &str,
            service: &str,
            account: &str,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
            match crate::apple_keychain::get_in(group, service, account) {
                Ok(value) => Ok(Some(Zeroizing::new(value))),
                Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
                Err(e) => Err(format!("keychain read failed: {e}")),
            }
        }

        fn add(
            &self,
            group: &str,
            service: &str,
            account: &str,
            value: &[u8],
        ) -> Result<(), String> {
            crate::apple_keychain::add_in(group, service, account, value)
                .map_err(|e| format!("keychain add failed: {e}"))
        }

        fn delete(&self, group: &str, service: &str, account: &str) -> Result<bool, String> {
            match crate::apple_keychain::delete_in(group, service, account) {
                Ok(()) => Ok(true),
                Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                Err(e) => Err(format!("keychain delete failed: {e}")),
            }
        }

        fn accounts(&self, service: &str) -> Result<Vec<String>, String> {
            crate::apple_keychain::accounts_in_any_group(service)
                .map_err(|e| format!("keychain search failed: {e}"))
        }
    }
}

#[cfg(all(test, not(target_os = "ios")))]
mod tests;

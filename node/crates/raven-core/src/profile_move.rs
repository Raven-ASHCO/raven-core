//! Keep watch (iOS): a profile moved from the app's own container into the
//! folder of the app group the app shares with its tunnel, so that the
//! tunnel's node can open it (docs/IOS.md 8.2). Builds for iOS only; the
//! move itself (`move_profile`) in debug builds only (on in release builds
//! from 2026-11-28, off again since 2026-11-29), and only
//! while `crate::keep_watch_gate` is open: the move asks it itself before
//! anything else and refuses with `KEEP_WATCH_HOLD` while it is shut
//! (raven-client's `profile.move` and `raven_profile_move` ask it first as
//! well, and answer `NOT_AVAILABLE_YET`); the steps that lead home run
//! whatever it says.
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
//! first; a move, an undo and a way back also hold the profile's instance
//! locks (no node has it open meanwhile). An engine holds the move's lock too, shared, for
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
//! A keychain keeps what it is told later than a file system that was told
//! to wait, so a phone that loses its power just after a move may come back
//! with the folders moved and the last copied keys gone again. The move
//! copies the identity key last: after a move in one run the shared group
//! has it only when it has every other copy too, and a moved profile's node
//! does not start without it. [`look`] (and a [`finish`], which then
//! removes nothing in that run) finds a profile in the group's folder whose
//! identity key or history key the shared group lacks (`copy_again`): with
//! the identity key gone and the moved folder as it came, every key is
//! copied there again from the app's own group, which still has each as it
//! was moved; else the history key and then the identity key only (an
//! older state of a conversation is worse than none: after such a loss on a
//! profile that was used, the conversations whose copies went start anew).
//! A caller runs it at a launch that finds the profile in the group's
//! folder, before it opens it. The tunnel cannot see the app's own keychain
//! group: with the identity key gone its node waits for that launch.
//!
//! The way back ([`back`]): a finished move taken back, the profile again
//! in the app's container and its keys again in the app's own access group
//! only, so that a build without the group opens it as before Keep watch.
//! One step, run again after a stop; once the profile left the group's
//! folder it only goes on, there is no undo of it. It ends at
//! [`Stage::BackMoved`]; its last part is a later run, which says
//! [`Stage::Before`], or back-moved once more while what is left cannot be
//! removed (so a caller never runs it in a loop). Its order:
//! - every key looked at, the folder copied beside the old place
//!   (`<name>.moving` there) and each key copied from the shared group into
//!   the app's own and read back, the profile's node stopped (its instance
//!   lock) and the profile still whole in the group ([`Stage::BackBegun`]
//!   after a stop here: a move's [`finish`] tidies that away, a new
//!   [`back`] makes the copy again);
//! - the group's folder renamed (`<name>.kept` there:
//!   [`Stage::BackHalfway`]); no file of the profile is read from here on;
//! - each key removed from the shared group once the app's own group has
//!   the same, and a last look that none is left in an app group;
//! - the copy put into the old place, where the mark lies: the two change
//!   places in one step where the file system has such a step (APFS has),
//!   so that the place is never empty, and the mark goes after
//!   ([`Stage::BackMoved`]: the run ends here, and the profile may be
//!   opened in its old place);
//! - a later run: the keys looked at once more (a phone that lost its power
//!   may come back with a removed key in the shared group again: it goes),
//!   then the group's kept folder, the last sign of the way back, removed.
//!
//! So a way back puts the folder in the old place only when none of its
//! keys is in two groups: what opens it there names no group and would
//! find both. And because a keychain keeps what it is told a little later
//! than a file system that was told to wait, [`back`] looks at the keys
//! again whenever it is run with the profile in its old place, after a way
//! back or with no move at all: what the shared group has of the profile
//! goes. Its caller runs it before the profile is opened there, and at
//! back-moved opens the profile only when the look has passed.
//!
//! Nothing here names a path, a key, an account or a group in what it says:
//! a group's name may hold the developer team's id.

pub use crate::profile_use::{old_place_left, InUse};
use crate::profile_use::{LEFT_HERE, MOVE_LOCK};
use crate::raven_passphrase::{profile_items_as, Item, Kind};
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
    /// A way back that stopped early: the profile whole in the new place,
    /// a copy of it (whole or not) beside the old one.
    BackBegun,
    /// On the way back: the new folder kept, the copy not yet in the old
    /// place.
    BackHalfway,
    /// Back in the old place; the new folder, kept, still to erase.
    BackMoved,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Before => "before",
            Stage::Halfway => "halfway",
            Stage::Moved => "moved",
            Stage::Finished => "finished",
            Stage::BackBegun => "back-begun",
            Stage::BackHalfway => "back-halfway",
            Stage::BackMoved => "back-moved",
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
    /// Keys copied into the shared group (a way back: into the app's own),
    /// keys found there already (the same value), keys removed.
    pub copied: usize,
    pub already: usize,
    pub removed: usize,
    /// A way back put the folder into the old place and took the mark out
    /// of it in one step of the file system (`into_place`).
    pub one_step: bool,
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
            one_step: false,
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
    /// Add-only, in the group this program adds to when it names none (the
    /// app's own: where a profile's keys are made before any move).
    fn add_own(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String>;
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
/// goes on; on a moved profile it does nothing. While
/// `crate::keep_watch_gate` is shut (every release build) it refuses with
/// `KEEP_WATCH_HOLD` and touches nothing.
#[cfg(target_os = "ios")]
pub fn move_profile(from: &Path, to: &Path, group: &str) -> Result<Report, MoveError> {
    move_with(from, to, group, &ios::Keychain)
}

/// Removes what a move kept (the old folder, the items outside `group`),
/// after a look as [`look`] takes it: a run that had to copy a key again
/// removes nothing.
/// After it there is no undo, only the way back ([`back`]). It also takes
/// away what a way back that stopped early left outside the group.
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

/// Looks at a moved profile's keys once more (`copy_again`): where the
/// shared group lost its identity key or its history key, they are copied
/// there again from the app's own group (and every other key too, while
/// the move is not finished and the moved profile was never used). With
/// the profile not in the group's folder, or
/// while another step or an op of the profile's node holds the move's lock,
/// it does nothing. It says the stage.
#[cfg(target_os = "ios")]
pub fn look(from: &Path, to: &Path, group: &str) -> Result<Report, MoveError> {
    look_with(from, to, group, &ios::Keychain)
}

/// Takes a finished move back: the profile at `to` (in the app group's
/// folder) again at `from` (in the app's container), its keys out of
/// `group` into the app's own access group. Run again after a stop, it goes
/// on; it is done when it says [`Stage::Before`].
#[cfg(target_os = "ios")]
pub fn back(from: &Path, to: &Path, group: &str) -> Result<Report, MoveError> {
    back_with(from, to, group, &ios::Keychain)
}

pub(crate) fn move_with(
    from: &Path,
    to: &Path,
    group: &str,
    keys: &dyn Keys,
) -> Result<Report, MoveError> {
    // Keep watch's gate, asked here too, before anything is looked at or
    // made (not even the move's lock): a caller that does not ask it never
    // moves a profile while it is shut (every release build). raven-client
    // asks it first and answers `NOT_AVAILABLE_YET`; this is the refusal of
    // a caller that did not.
    if !crate::keep_watch_gate::keep_watch_live() {
        return Err(refused(crate::keep_watch_gate::KEEP_WATCH_HOLD));
    }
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
            // Its keys were copied by an earlier run, maybe before the
            // phone lost its power: looked at once more. The move is done
            // either way (a look that does not go is taken again later).
            let mut report = Report::at(Stage::Moved);
            let _ = copy_again(&places, Stage::Moved, group, keys, &mut report);
            return Ok(report);
        }
        done @ (Stage::Moved | Stage::Finished | Stage::BackBegun) => return Ok(Report::at(done)),
        Stage::BackHalfway | Stage::BackMoved => return Err(on_its_way_back()),
    }
    check_profile(&places.from)?;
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
    let at = stage_of(&places)?;
    match at {
        Stage::Moved | Stage::Finished | Stage::BackBegun => {}
        Stage::Before | Stage::Halfway => {
            return Err(refused("the profile is not moved yet: nothing was removed"))
        }
        Stage::BackHalfway | Stage::BackMoved => return Err(on_its_way_back()),
    }
    // Before a key outside the group goes: where the shared group lost one
    // of the profile's fixed keys, what is outside it is copied there
    // again. The run that had to do so removes nothing: the keychain keeps
    // what it was just told a little later than the kept folder's removal
    // would be kept, and a later run finishes.
    let mut report = Report::at(Stage::Moved);
    copy_again(&places, at, group, keys, &mut report)?;
    if report.copied > 0 {
        report.stage = at;
        return Ok(report);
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
    // What a way back that stopped left beside the old place: its copy of
    // the folder goes with its copies of the keys, under the lock (a new way
    // back makes its copy anew there).
    if from_there(&places.back_moving)? {
        std::fs::remove_dir_all(&places.back_moving)
            .map_err(|e| stopped("an earlier copy could not be removed", e))?;
        sync_dir(&parent_of(&places.back_moving)?)?;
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
        Stage::Finished | Stage::BackBegun => {
            return Err(refused(
                "the move was finished: it is not undone any more, only taken back",
            ));
        }
        Stage::BackHalfway | Stage::BackMoved => return Err(on_its_way_back()),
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

pub(crate) fn look_with(
    from: &Path,
    to: &Path,
    group: &str,
    keys: &dyn Keys,
) -> Result<Report, MoveError> {
    let places = places(from, to)?;
    let group = shared_group(group)?;
    check_places(&places)?;
    let in_group = |at: Stage| matches!(at, Stage::Moved | Stage::Finished | Stage::BackBegun);
    let at = stage_of(&places)?;
    if !in_group(at) {
        return Ok(Report::at(at));
    }
    // A look waits for nobody: it is taken again at the next launch.
    let Ok(_step) = hold_move_for(&places, LOOK_WAIT) else {
        return Ok(Report::at(at));
    };
    let at = stage_of(&places)?;
    let mut report = Report::at(at);
    if in_group(at) {
        copy_again(&places, at, group, keys, &mut report)?;
    }
    Ok(report)
}

pub(crate) fn back_with(
    from: &Path,
    to: &Path,
    group: &str,
    keys: &dyn Keys,
) -> Result<Report, MoveError> {
    let places = places(from, to)?;
    let group = shared_group(group)?;
    check_places(&places)?;
    let _step = hold_move(&places)?;
    let mut report = Report::at(Stage::Before);
    let mut stage = stage_of(&places)?;
    if matches!(stage, Stage::Halfway | Stage::Moved) {
        return Err(refused(
            "the move into the group's folder is not finished yet: nothing was changed",
        ));
    }
    // No node has the profile open, in either place, while this runs.
    let _held = hold(&[&places.from, &places.to])?;
    // Taken again under the locks: another step may have run.
    if stage_of(&places)? != stage {
        return Err(refused(
            "another step changed the folders meanwhile: run this again",
        ));
    }
    if matches!(stage, Stage::Finished | Stage::BackBegun) {
        check_profile(&places.to)?;
        // The keys first, as a move lists them (the session store's side
        // files are then in the copy too), and every one of them looked
        // at: a refusal comes before anything changes, an earlier try's
        // copy too.
        let items = items(&places.to, keys)?;
        let steps = keys_home_plan(&items, group, keys)?;
        let outside = steps.iter().any(HomeStep::outside);
        // The copy's folder: one an earlier try left is emptied, and where
        // there is none it is made before anything else. So while keys of
        // an earlier try are outside the group, the folders say back-begun
        // wherever this stops (the folder goes again only after a copy that
        // did not go with no key outside), and a finish or a new way back
        // tidies them.
        if from_there(&places.back_moving)? {
            empty_folder(&places.back_moving)?;
        } else {
            // (A mark under the copy's name, which no stop leaves while the
            // profile is in the group's folder, would be in the way.)
            take_word(&places.back_moving)?;
            make_folder(&places.back_moving)?;
        }
        sync_dir(&parent_of(&places.back_moving)?)?;
        if let Err(e) = copy_into(&places.to, &places.back_moving, &mut report) {
            if outside {
                // Keys of an earlier try are outside the group still: the
                // copy's folder stays as the sign of them (emptied: its
                // space is given back), and a finish or a new way back
                // tidies them.
                let _ = empty_folder(&places.back_moving);
            } else {
                // No key outside the group: nothing was changed, and the
                // copy goes.
                let _ = std::fs::remove_dir_all(&places.back_moving);
            }
            return Err(e);
        }
        keys_home(steps, group, keys, &mut report)?;
        // Out of the tunnel's reach. From here the way back only goes on:
        // nothing is refused any more, and what does not go stops.
        rename(&places.to, &places.back_kept)?;
        stage = Stage::BackHalfway;
    }
    if stage == Stage::BackHalfway {
        // Neither place has the folder, and no file of it is read: the
        // keys are known by their names, as the keychain has them.
        let items = named_items(&places.to, keys)?;
        // No key in two groups once the folder is in the old place: what
        // opens it there names no group, and would find both.
        leave_group(&items, group, keys, Live::Shared, &mut report)?;
        all_home(&items, keys, true)?;
        report.one_step = into_place(&places.back_moving, &places.from)?;
        // In its old place, its keys in the app's own group. The kept
        // folder, the last sign of this way back, stays for a later run:
        // the keychain keeps what it is told a little later than a file
        // system that was told to wait, so a phone that loses its power in
        // this moment may come back with a removed key in the shared group
        // again. A later run looks once more.
        report.stage = Stage::BackMoved;
        return Ok(report);
    }
    // The folder is in its old place: after a way back (this is a later
    // run of it), or with no move at all. The keys are looked at: what the
    // shared group has of this profile goes, and here the app's own group's
    // value is the profile's. (A keychain that had not kept its last word
    // when the phone lost its power gives a removed key back; a move that
    // was undone and stopped leaves one.) An error from here says that the
    // look did not pass (or, with no move at all, that what a stopped move
    // left in the folders could not be removed); at back-moved its caller
    // then opens nothing.
    let items = named_items(&places.to, keys)?;
    leave_group(&items, group, keys, Live::Own, &mut report)?;
    all_home(&items, keys, false)?;
    if stage == Stage::Before {
        // No move at all: what a move that stopped (and is not gone on
        // with) left in the folders goes too, as an undo takes it: its copy
        // in the group's folder, and half a mark beside the old place.
        if there(&places.moving).map_err(stops)? {
            std::fs::remove_dir_all(&places.moving)
                .map_err(|e| stopped("the new folder's copy could not be removed", e))?;
            sync_dir(&parent_of(&places.moving)?)?;
        }
        if let Some(beside) = beside_of(&places.from) {
            if std::fs::symlink_metadata(&beside).is_ok_and(|m| m.is_file()) {
                let _ = std::fs::remove_file(&beside);
            }
        }
    }
    if stage == Stage::BackMoved {
        // The keys are the app's own group's alone. What the way back left
        // in the folders goes: the mark, where the last step left it under
        // the copy's name, and the kept folder, plainly (the same bytes lie
        // in the old place, which has its record). Where that does not go
        // now, a later run takes it: the stage says so, and the profile is
        // in its place either way.
        let has_record = matches!(
            crate::identity_store::recorded_identity_backend(&places.from),
            Ok(Some(_))
        );
        if has_record
            && take_word(&places.back_moving).is_ok()
            && std::fs::remove_dir_all(&places.back_kept).is_ok()
        {
            let _ = parent_of(&places.back_kept).and_then(|dir| sync_dir(&dir));
        }
        // As the folders say now.
        report.stage = stage_of(&places).unwrap_or(Stage::BackMoved);
    }
    Ok(report)
}

/// The way back's last step: the folder at `copy` into the old place
/// `from`. Where the move's mark lies there, the two change places in one
/// step on a file system that has such a step (APFS has): the place is
/// never empty, so nothing makes a folder there meanwhile; the mark, then
/// under the copy's name, is removed after. Where that step is not to be
/// had (or did not go, for whatever reason), the mark goes first and the
/// folder is renamed: a stop between the two leaves the place empty, and an
/// engine opens nothing there while the copy lies beside it
/// (`profile_use::old_place_left`). `Ok(true)`: it went as one step.
fn into_place(copy: &Path, from: &Path) -> Result<bool, MoveError> {
    let marked = match std::fs::symlink_metadata(from) {
        Ok(meta) if meta.is_file() && left_here(from)? => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Ok(_) => {
            return Err(MoveError::Stopped(
                "something other than the move's mark is in the old place".into(),
            ))
        }
        Err(e) => return Err(stopped("a folder could not be looked at", e)),
    };
    // The copy is there before the mark is touched.
    if !there(copy).map_err(stops)? {
        return Err(MoveError::Stopped(
            "the copy for the old place is not there".into(),
        ));
    }
    if marked {
        if swap(copy, from) {
            sync_dir(&parent_of(from)?)?;
            take_word(copy).map_err(stops)?;
            return Ok(true);
        }
        take_word(from).map_err(stops)?;
    }
    rename(copy, from)?;
    Ok(false)
}

/// Whether the two changed places in one step of the file system. `false`:
/// they are as they were (this file system has no such step, or it did not
/// go).
#[cfg(target_vendor = "apple")]
fn swap(a: &Path, b: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    #[cfg(all(test, target_os = "macos"))]
    if NO_SWAP.with(std::cell::Cell::get) {
        return false;
    }
    let name = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes()).ok();
    let (Some(a), Some(b)) = (name(a), name(b)) else {
        return false;
    };
    // SAFETY: two NUL-terminated strings that live through the call.
    unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) == 0 }
}

#[cfg(not(target_vendor = "apple"))]
fn swap(_a: &Path, _b: &Path) -> bool {
    false
}

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    /// A test's word: as on a file system with no step that swaps two
    /// names (the way back's last step then goes its other way).
    static NO_SWAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A test runs the way back's last step as a file system without the one
/// step does (`on`), on this thread.
#[cfg(all(test, not(target_os = "ios")))]
fn no_swap_for_test(on: bool) {
    #[cfg(target_os = "macos")]
    NO_SWAP.with(|no| no.set(on));
    #[cfg(not(target_os = "macos"))]
    let _ = on;
}

/// After the way back's first rename nothing is refused: what does not go
/// stopped.
fn stops(e: MoveError) -> MoveError {
    match e {
        MoveError::Refused(why) | MoveError::Stopped(why) => MoveError::Stopped(why),
    }
}

// ── The places and their stage ──────────────────────────────────────────────

struct Places {
    from: PathBuf,
    kept: PathBuf,
    to: PathBuf,
    moving: PathBuf,
    /// The way back's two: the new folder kept (`<name>.kept` beside the
    /// new place), and the copy for the old place (`<name>.moving` beside
    /// that).
    back_kept: PathBuf,
    back_moving: PathBuf,
}

/// The folders of a move and of its way back: each in its canonical parent
/// (which must exist), under a plain name.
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
        back_kept: to_parent.join(format!("{to_name}.kept")),
        back_moving: from_parent.join(format!("{from_name}.moving")),
        from,
        to,
    })
}

fn stage_of(p: &Places) -> Result<Stage, MoveError> {
    let there_now = (
        from_there(&p.from)?,
        there(&p.kept)?,
        there(&p.moving)?,
        there(&p.to)?,
    );
    // The way back's own two folders: its copy beside the old place (the
    // mark may lie under that name for a moment: `into_place`), and the new
    // folder kept.
    let back = (from_there(&p.back_moving)?, there(&p.back_kept)?);
    match (there_now, back) {
        ((true, false, _, false), (false, false)) => Ok(Stage::Before),
        ((false, true, true, false), (false, false)) => Ok(Stage::Halfway),
        ((false, true, false, true), (false, false)) => Ok(Stage::Moved),
        ((false, false, false, true), (false, false)) => Ok(Stage::Finished),
        ((false, false, false, true), (true, false)) => Ok(Stage::BackBegun),
        ((false, false, false, false), (true, true)) => Ok(Stage::BackHalfway),
        ((true, false, false, false), (false, true)) => Ok(Stage::BackMoved),
        ((false, false, false, false), (false, false)) => {
            Err(refused("there is no profile at either place"))
        }
        _ => Err(refused(
            "the folders are not as a move leaves them: nothing was changed",
        )),
    }
}

/// What a step of the move itself says while a way back is under way.
fn on_its_way_back() -> MoveError {
    refused("the profile is on its way back to its old place: that goes on first")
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

/// Whether the profile is in its old place for an engine to open: nothing
/// of a move at either place, or only what a way back has still to remove
/// in the group's folder ([`Stage::BackMoved`]: the keys were in the app's
/// own group alone when the folder came there, and a way back's later run
/// looks again); or no profile at all. `None`: the places cannot be told (a
/// folder they should lie in is missing).
pub fn untouched(from: &Path, to: &Path) -> Option<bool> {
    let p = places(from, to).ok()?;
    let absent = |path: &Path| matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    Some(
        matches!(stage_of(&p), Ok(Stage::Before | Stage::BackMoved))
            || [
                &p.from,
                &p.kept,
                &p.moving,
                &p.to,
                &p.back_kept,
                &p.back_moving,
            ]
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

/// What a move, and its way back, need of the profile in the folder `dir`.
fn check_profile(dir: &Path) -> Result<(), MoveError> {
    use crate::identity_store::IdentityStoreBackend;
    match crate::identity_store::recorded_identity_backend(dir) {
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
    match crate::keystore_select::has_passphrase(dir) {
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
/// lock whose folder is not there yet is no node's. (A lock need not lie in
/// its profile's folder: on an iPhone that of a profile in the group's
/// folder lies in the group's root, and is taken here though the profile's
/// folder is away. The tunnel's node holds it there for the moment of each
/// start it tries; a step that meets it is refused, and run again.)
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
    hold_move_for(p, STEP_WAIT)
}

/// How long a look waits for the move's lock (it runs at an app's launch,
/// on its main thread).
const LOOK_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// [`hold_move`], waiting up to `wait` for the lock.
fn hold_move_for(p: &Places, wait: std::time::Duration) -> Result<Held, MoveError> {
    use std::os::fd::AsRawFd;
    let root = crate::paths::app_group_root(&p.to)
        .ok_or_else(|| refused("the new place is not in an app group's folder"))?;
    let file = open_lock(&root.join(MOVE_LOCK))?;
    let until = std::time::Instant::now() + wait;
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
    make_folder(into)?;
    copy_into(from, into, report)
}

/// A folder of a copy, made 0700; one that is there is an error.
fn make_folder(dir: &Path) -> Result<(), MoveError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| stopped("a folder of the copy could not be made", e))
}

/// Removes all that lies in the folder `dir` (an earlier copy); the folder
/// itself stays.
fn empty_folder(dir: &Path) -> Result<(), MoveError> {
    use std::os::unix::fs::PermissionsExt;
    let gone = |e: std::io::Error| stopped("an earlier copy could not be removed", e);
    // As a folder made here is: its owner's alone.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(gone)?;
    for entry in std::fs::read_dir(dir).map_err(gone)? {
        let entry = entry.map_err(gone)?;
        if entry.file_type().map_err(gone)?.is_dir() {
            std::fs::remove_dir_all(entry.path()).map_err(gone)?;
        } else {
            std::fs::remove_file(entry.path()).map_err(gone)?;
        }
    }
    Ok(())
}

/// [`copy_tree`] into the folder `into`, which is there and empty.
fn copy_into(from: &Path, into: &Path, report: &mut Report) -> Result<(), MoveError> {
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
    profile_items_as(Some(dir), dir, &|service| keys.accounts(service))
        .map_err(|_| MoveError::Stopped("the profile's keys could not be listed".into()))
}

/// The keys of the profile whose place is `place`, by their names alone:
/// the identity, the history key, the prekey state, and each conversation's
/// key the keychain has in any group. No file of the profile is read:
/// between a way back's renames neither place has its folder, and every key
/// there is of it the keychain names itself.
fn named_items(place: &Path, keys: &dyn Keys) -> Result<Vec<Item>, MoveError> {
    profile_items_as(None, place, &|service| keys.accounts(service))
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
    // The identity key is copied last: where the shared group has it, it
    // has every copy made before it too (a keychain that lost its last
    // changes lost that one first), and the moved profile's node does not
    // start without it (`copy_again`).
    steps.sort_by_key(
        |step| matches!(step, KeyStep::Copy { item, .. } if item.kind == Kind::Identity),
    );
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

/// A profile in the group's folder whose identity key, or history key, the
/// shared group lacks while the app's own group has it. A keychain keeps
/// what it is told later than a file system that was told to wait: a phone
/// that lost its power just after a move may come back with the folders
/// moved and the last copied keys gone again, the identity key (copied
/// last) first of all. Without it the profile's node does not start, and
/// neither a finish nor an undo nor a way back goes; with it and without
/// the history key, a node that cannot see the app's own group could make
/// a new history key.
///
/// What the app's own group has of the profile is copied into the shared
/// group again, each key read back, the identity key last:
/// - with the identity key lacking, the move not finished (`at`) and the
///   moved folder as it came (its node never ran on it): every key the
///   shared group lacks. The own group has each as it was moved, and none
///   is older than the profile's own records.
/// - else the history key and the identity key only, which never change.
///   A conversation's state and the prekey state change as they are used,
///   and an older state is worse for them than none (without one the node
///   starts that conversation anew). A folder that cannot be compared
///   counts as changed.
///
/// Where the shared group has both fixed keys nothing is done: whatever
/// else it lacks, the profile's node took away itself. Nothing is removed,
/// and no key the shared group has is touched. A profile whose keys are not
/// in the keychain (a Raven passphrase was set on it) is left alone.
fn copy_again(
    p: &Places,
    at: Stage,
    group: &str,
    keys: &dyn Keys,
    report: &mut Report,
) -> Result<(), MoveError> {
    if check_profile(&p.to).is_err() {
        return Ok(());
    }
    let identity = crate::identity_store::keychain_item(&p.to);
    let history = crate::chat_history::history_key_item(&p.to);
    // Lacking in the shared group, and in exactly one group of the app's
    // own to copy it from.
    let lacking = |item: &(&'static str, String)| -> Result<bool, MoveError> {
        let groups = keys
            .groups(item.0, &item.1)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        Ok(!groups.iter().any(|g| g == group)
            && groups.iter().filter(|g| !is_app_group(g)).count() == 1)
    };
    let (no_identity, no_history) = (lacking(&identity)?, lacking(&history)?);
    if !no_identity && !no_history {
        return Ok(());
    }
    // (By their names: the session store is not read. A conversation it
    // lists that has no key in the keychain has nothing to copy.)
    let every = if no_identity && at == Stage::Moved && same_tree(&p.to, &p.kept).unwrap_or(false) {
        Some(named_items(&p.to, keys)?)
    } else {
        None
    };
    let mut lost: Vec<(&'static str, String, bool)> = Vec::new();
    match every {
        Some(every) => lost.extend(
            every
                .into_iter()
                .filter(|item| item.kind != Kind::Identity)
                .map(|item| (item.service, item.account, item.kind == Kind::HistKey)),
        ),
        None => lost.push((history.0, history.1, true)),
    }
    lost.push((identity.0, identity.1, true));
    for (service, account, fixed) in lost {
        let groups = keys
            .groups(service, &account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        if groups.iter().any(|g| g == group) {
            continue;
        }
        let outside: Vec<&String> = groups.iter().filter(|g| !is_app_group(g)).collect();
        let [own] = outside.as_slice() else {
            continue;
        };
        let read = |g: &str| {
            keys.get(g, service, &account)
                .map_err(|e| stopped("a key could not be read", e))
        };
        // The identity key and the history key are 32 bytes; a damaged one
        // is no key to copy.
        let Some(value) = read(own)?.filter(|value| !fixed || value.len() == 32) else {
            continue;
        };
        keys.add(group, service, &account, &value)
            .map_err(|e| stopped("a key could not be copied into the shared group", e))?;
        let back = read(group);
        if !matches!(&back, Ok(Some(back)) if back[..] == value[..]) {
            // What was added here and does not read back as it was written
            // goes again (the add is add-only: it is this run's own). Not
            // after a read that failed while the identity key is in the
            // group: a node may run there, and have taken the history key
            // this run added for its own.
            if no_identity || back.is_ok() {
                let _ = keys.delete(group, service, &account);
            }
            return Err(back.err().unwrap_or_else(|| {
                MoveError::Stopped(
                    "a key read back from the shared group differs: run this again".into(),
                )
            }));
        }
        report.copied += 1;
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

/// What [`keys_home`] does with one item ([`keys_home_plan`] says which).
enum HomeStep<'a> {
    /// Copy the shared group's value into the app's own group (`replace`:
    /// the group outside the shared one whose copy differs and goes first).
    Copy {
        item: &'a Item,
        value: Zeroizing<Vec<u8>>,
        replace: Option<String>,
    },
    /// The app's own group has the same value already.
    Already,
    /// A copy in the named group outside the shared one whose key the
    /// profile no longer has.
    Drop(&'a Item, String),
}

impl HomeStep<'_> {
    /// Whether this step found a copy of its key outside the shared group
    /// (an earlier try's).
    fn outside(&self) -> bool {
        !matches!(self, HomeStep::Copy { replace: None, .. })
    }
}

/// What the way back's copy of the keys has to do: every item is looked
/// at, and nothing is changed, so that a refusal comes before anything
/// changes ([`keys_home`] does it). The profile is in the group's folder
/// and its node stopped: the shared group's keys are the profile's, and
/// nothing opens a copy outside it. One an earlier way back that stopped
/// left there is made again from the shared group's when that changed
/// since, or removed (a conversation's, or the prekey state's) when the
/// shared group has none any more.
fn keys_home_plan<'a>(
    items: &'a [Item],
    group: &str,
    keys: &dyn Keys,
) -> Result<Vec<HomeStep<'a>>, MoveError> {
    let mut steps = Vec::with_capacity(items.len());
    for item in items {
        let groups = keys
            .groups(item.service, &item.account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        let inside = groups.iter().any(|g| g == group);
        let outside: Vec<&String> = groups.iter().filter(|g| *g != group).collect();
        let own = match outside.as_slice() {
            [] => None,
            [one] if is_app_group(one) => {
                return Err(refused(
                    "a key of this profile is in another app group: nothing was moved",
                ))
            }
            [one] => Some(one.as_str()),
            _ => {
                return Err(refused(
                    "a key of this profile is in more than one access group: nothing was moved",
                ))
            }
        };
        if !inside {
            match own {
                None if item.kind == Kind::Identity => {
                    return Err(refused(
                        "this profile's identity key is not in the keychain: nothing was moved",
                    ))
                }
                None => {}
                Some(_) if matches!(item.kind, Kind::Identity | Kind::HistKey) => {
                    return Err(refused(
                        "a key of this profile is not in the shared group: nothing was moved",
                    ))
                }
                Some(own) => steps.push(HomeStep::Drop(item, own.to_owned())),
            }
            continue;
        }
        let read = |g: &str| {
            keys.get(g, item.service, &item.account)
                .map_err(|e| stopped("a key could not be read", e))
        };
        let value = read(group)?.ok_or_else(|| {
            MoveError::Stopped("a key went while it was read: run this again".into())
        })?;
        well_sized(item, &value)?;
        let same = match own {
            Some(own) => read(own)?.is_some_and(|there| there[..] == value[..]),
            None => false,
        };
        // The identity never changes: a copy of it outside the group that
        // differs is not this profile's, and is not removed here.
        if !same && own.is_some() && item.kind == Kind::Identity {
            return Err(refused(
                "the identity key outside the shared group differs from the profile's: nothing \
                 was moved",
            ));
        }
        steps.push(if same {
            HomeStep::Already
        } else {
            HomeStep::Copy {
                item,
                value,
                replace: own.map(str::to_owned),
            }
        });
    }
    Ok(steps)
}

/// The way back's copy of the keys ([`keys_home_plan`]'s steps): each item
/// of the shared group copied into the app's own group and read back.
/// Nothing is refused here: what does not go stops.
fn keys_home(
    steps: Vec<HomeStep<'_>>,
    group: &str,
    keys: &dyn Keys,
    report: &mut Report,
) -> Result<(), MoveError> {
    for step in steps {
        match step {
            HomeStep::Already => report.already += 1,
            HomeStep::Drop(item, own) => {
                if keys
                    .delete(&own, item.service, &item.account)
                    .map_err(|e| {
                        stopped("a key outside the shared group could not be removed", e)
                    })?
                {
                    report.removed += 1;
                }
            }
            HomeStep::Copy {
                item,
                value,
                replace,
            } => {
                if let Some(own) = replace {
                    keys.delete(&own, item.service, &item.account)
                        .map_err(|e| {
                            stopped("a key outside the shared group could not be removed", e)
                        })?;
                }
                put_own(item, &value, group, keys)?;
                report.copied += 1;
            }
        }
    }
    Ok(())
}

/// Adds `value` as `item` in the app's own group (the add names none) and
/// reads it back from the one group other than `group` that then has it.
/// An add that landed in an app group, or reads back otherwise, is taken
/// away again.
fn put_own(item: &Item, value: &[u8], group: &str, keys: &dyn Keys) -> Result<(), MoveError> {
    keys.add_own(item.service, &item.account, value)
        .map_err(|e| stopped("a key could not be copied into the app's own group", e))?;
    let outside = outside_groups(keys, item, group)?;
    let [own] = outside.as_slice() else {
        return Err(MoveError::Stopped(
            "a key copied into the app's own group is not found there: run this again".into(),
        ));
    };
    if is_app_group(own) {
        // Never with an app's own keychain group first in its list; what
        // was added goes again, so that no other app group keeps a key.
        let _ = keys.delete(own, item.service, &item.account);
        return Err(MoveError::Stopped(
            "this program adds its keys to an app group: they cannot come back".into(),
        ));
    }
    let back = keys
        .get(own, item.service, &item.account)
        .map_err(|e| stopped("a key could not be read", e))?;
    if !back.is_some_and(|back| back[..] == value[..]) {
        // What was added here and reads otherwise goes again: no value but
        // the profile's stays under the key's name.
        let _ = keys.delete(own, item.service, &item.account);
        return Err(MoveError::Stopped(
            "a key read back from the app's own group differs: run this again".into(),
        ));
    }
    Ok(())
}

/// Whose value of a key is the profile's while the shared group and the
/// app's own both have one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Live {
    /// The shared group's: the folder has not reached the old place, and
    /// nothing opened the profile since its keys were copied.
    Shared,
    /// The app's own: the folder is in the old place, where what opens it
    /// names no group.
    Own,
}

/// Each key the shared group still has goes from it, once the app's own
/// group has one: no file of the profile is read, the keys are known by
/// their names. Between a way back's renames ([`Live::Shared`]: neither
/// place has the folder, nothing opens the profile) [`keys_home`] made the
/// own group's the same; where a stop or anything else left it otherwise,
/// the shared group's value is copied first, and read back before the
/// shared one goes. With the folder in the old place ([`Live::Own`]) the
/// own group's value stays as it is, and what the shared group has of the
/// key goes (what opens the profile there keeps its keys in the own group;
/// a copy the keychain gave back is of the time before the way back
/// ended). An identity key that differs between the two groups is never
/// removed, in either: the way back stops.
fn leave_group(
    items: &[Item],
    group: &str,
    keys: &dyn Keys,
    live: Live,
    report: &mut Report,
) -> Result<(), MoveError> {
    for item in items {
        let groups = keys
            .groups(item.service, &item.account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        if !groups.iter().any(|g| g == group) {
            continue;
        }
        let outside: Vec<&String> = groups.iter().filter(|g| *g != group).collect();
        let read = |g: &str| {
            keys.get(g, item.service, &item.account)
                .map_err(|e| stopped("a key could not be read", e))
        };
        let value = read(group)?.ok_or_else(|| {
            MoveError::Stopped("a key went while it was read: run this again".into())
        })?;
        match outside.as_slice() {
            [] => {
                put_own(item, &value, group, keys)?;
                report.copied += 1;
            }
            [own] if !is_app_group(own) => {
                let same = read(own)?.is_some_and(|there| there[..] == value[..]);
                // The identity never changes: of two that differ neither
                // is removed here, whichever place the folder is in.
                if !same && item.kind == Kind::Identity {
                    return Err(MoveError::Stopped(
                        "the identity key in the app's own group is not the one in the shared \
                         group: neither was removed"
                            .into(),
                    ));
                }
                if !same && live == Live::Shared {
                    keys.delete(own, item.service, &item.account).map_err(|e| {
                        stopped("a key outside the shared group could not be removed", e)
                    })?;
                    put_own(item, &value, group, keys)?;
                    report.copied += 1;
                }
            }
            _ => {
                return Err(MoveError::Stopped(
                    "a key of this profile is in more groups than a move leaves it in".into(),
                ))
            }
        }
        if keys
            .delete(group, item.service, &item.account)
            .map_err(|e| stopped("a key in the shared group could not be removed", e))?
        {
            report.removed += 1;
        }
    }
    Ok(())
}

/// The last look before the folder goes into the old place, and each look
/// while it is there: none of the profile's keys is in an app group (the
/// shared one under another name too); and, on the way (`identity`: the
/// profile came with its identity in the keychain), its identity key is in
/// a group.
fn all_home(items: &[Item], keys: &dyn Keys, identity: bool) -> Result<(), MoveError> {
    for item in items {
        let groups = keys
            .groups(item.service, &item.account)
            .map_err(|e| stopped("the keychain could not be searched", e))?;
        if groups.iter().any(|g| is_app_group(g)) {
            return Err(MoveError::Stopped(
                "a key of this profile is still in an app group".into(),
            ));
        }
        if identity && item.kind == Kind::Identity && groups.is_empty() {
            return Err(MoveError::Stopped(
                "this profile's identity key is in no group".into(),
            ));
        }
    }
    Ok(())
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

        fn add_own(&self, service: &str, account: &str, value: &[u8]) -> Result<(), String> {
            crate::apple_keychain::add_own(service, account, value)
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

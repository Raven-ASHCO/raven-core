//! `profile.move {step, to, group}` (Keep watch, builds for iOS only; its
//! one step into the group's folder, `move`, also needs raven-core's
//! `keep_watch_gate` open: never in a release build (on from 2026-11-28,
//! off again since 2026-11-29), in a debug build unless
//! `RAVEN_LAB_KEEP_WATCH=0`. A closed gate refuses `move`
//! with `KEEP_WATCH_HOLD`, as `NOT_AVAILABLE_YET`, and still lets `state`,
//! `finish`, `undo`, `back` and `look` run, so that a gate closed again
//! brings a moved profile home: the app's way back for a profile the
//! tunnel's node used runs `undo`, `finish` and `back`. Every other build
//! answers `NOT_AVAILABLE_YET` to every step): this engine's
//! profile (`RAVEN_DATA_DIR`, in the app's container)
//! moved to `to`, the same place below the folder of the app group the app
//! shares with its tunnel, its keychain items into the access group `group`
//! (that app group's name), so that the tunnel's node opens it (raven-core
//! `profile_move`; docs/IOS.md 8.2). `step` is `state`, `move`, `finish`
//! (removes the old copy: no undo after it), `undo`, or `back` (a finished
//! move taken back: the profile in the app's container again, its keys in
//! the app's own access group only; it ends at `back-moved`, where the
//! profile may be opened in its old place, and a run at a later launch,
//! before the profile is opened, looks at the keys again, removes what is
//! left in the group's folder and says `before`; run with no move at all it
//! looks at the keys and removes what a move that stopped left in the
//! group's folder). `look`: a profile in the group's folder whose identity
//! key or history key the shared keychain group lost (a phone that lost its
//! power just after a move) gets them copied there again from the app's own
//! group, and every other key too while it was never used; it changes
//! nothing else, waits for nobody, and is run at a launch before the profile
//! is opened. `finish` looks first as well: a run of it that had to copy a
//! key removes nothing and says the stage it found.
//!
//! The app calls it first thing in a launch of its own, before any other op
//! has opened the profile. While a step runs, and once the profile is not in
//! its old place any more (halfway, moved, finished, or on its way back and
//! not there yet), this engine refuses every op but this one and `app.info`:
//! the profile is no longer where it looks. That holds in a later launch too (iOS): the folders say so
//! (`profile_move::old_place_left`), and what the move leaves in the old
//! place lets no profile be made there.
//!
//! And on iOS every op of an engine whose profile is in an app group's
//! folder (the tunnel's node's, the app as its client) holds the move's
//! lock, shared, while it runs, and runs only where the profile's folder is
//! ([`in_use`]): no step of a move runs under an op, and no op makes the
//! folder anew once an undo took the profile back.
//!
//! The answer: `{stage, files, bytes, keys_copied, keys_already,
//! keys_removed, one_step}`, numbers and the stage only (no path, no key, no
//! group); `one_step`: a way back put the folder into its old place and took
//! the mark out of it in one step of the file system.

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::engine::Inner;
use crate::envelope::{code, ApiError, Args, OpResult};

const OP: &str = "profile.move";

/// What an engine knows of its profile's move (one per engine).
pub(crate) struct Moved {
    /// The profile is not in its old place: a step of this engine moved it
    /// or runs now; on iOS also a move of an earlier launch, read from the
    /// folders at the first op.
    away: AtomicBool,
    #[cfg(unix)]
    looked: std::sync::Once,
    /// The app group's folder the profile lies in, asked once (`None` in
    /// it: in none).
    #[cfg(unix)]
    group_root: std::sync::OnceLock<Option<PathBuf>>,
}

impl Default for Moved {
    fn default() -> Self {
        Self {
            away: AtomicBool::new(false),
            #[cfg(unix)]
            looked: std::sync::Once::new(),
            #[cfg(unix)]
            group_root: std::sync::OnceLock::new(),
        }
    }
}

/// A step of a move that may change the folders runs in this process: no
/// engine of the process opens a profile meanwhile (a second engine on the
/// profile would not know of the first one's step otherwise).
static STEP_RUNS: AtomicBool = AtomicBool::new(false);

impl Moved {
    /// Whether this engine's profile is no longer in its old place: every
    /// op but [`OP`] and `app.info` is refused ([`moved_away_error`]).
    pub(crate) fn away(&self) -> bool {
        self.away.load(Ordering::SeqCst)
    }
}

/// A unit test's stand-in for iOS, on its own thread: a folder that counts
/// as an app group's, the look at the folders that only iOS takes, and
/// whether this engine is the tunnel's (its node answers other programs).
#[cfg(all(test, unix))]
mod seam {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    thread_local! {
        static ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static LOOK: Cell<bool> = const { Cell::new(false) };
        static TUNNEL: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn set(root: Option<&Path>, look: bool) {
        ROOT.with(|r| *r.borrow_mut() = root.map(Path::to_path_buf));
        LOOK.with(|l| l.set(look));
        TUNNEL.with(|t| t.set(look));
    }

    pub(super) fn as_the_tunnel(on: bool) {
        TUNNEL.with(|t| t.set(on));
    }

    pub(super) fn tunnel() -> bool {
        TUNNEL.with(Cell::get)
    }

    pub(super) fn root_for(dir: &Path) -> Option<PathBuf> {
        ROOT.with(|r| r.borrow().clone())
            .filter(|root| dir.starts_with(root))
    }

    pub(super) fn looks() -> bool {
        LOOK.with(Cell::get)
    }
}

#[cfg(all(not(test), unix))]
mod seam {
    use std::path::{Path, PathBuf};

    pub(super) fn root_for(_dir: &Path) -> Option<PathBuf> {
        None
    }

    pub(super) fn looks() -> bool {
        false
    }

    pub(super) fn tunnel() -> bool {
        false
    }
}

/// Every op but [`OP`] and `app.info` once the profile left its old place.
/// iOS: the folders are looked at once, at the first such op, for a move of
/// an earlier launch (`profile_use::old_place_left`). Not elsewhere: there
/// a folder beside a profile that merely ends in `.kept` closes nothing.
pub(crate) fn refused_after_the_move(inner: &Inner, op: &str) -> bool {
    if matches!(op, OP | "app.info") {
        return false;
    }
    #[cfg(unix)]
    if cfg!(target_os = "ios") || seam::looks() {
        inner.moved.looked.call_once(|| {
            let Ok(dir) = inner.data_dir() else {
                return;
            };
            // A profile in an app group's folder is no old place of a move:
            // each of its ops runs only where its folder is ([`in_use`]),
            // asked anew. A move's copy or a way back's kept folder may lie
            // beside it for a while; a look taken then would close this
            // engine for good.
            let in_group = inner
                .moved
                .group_root
                .get_or_init(|| group_root(dir))
                .is_some();
            if !in_group && raven_core::profile_use::old_place_left(dir) {
                inner.moved.away.store(true, Ordering::SeqCst);
            }
        });
    }
    refused_when(inner.moved.away() || STEP_RUNS.load(Ordering::SeqCst), op)
}

fn refused_when(moved: bool, op: &str) -> bool {
    moved && !matches!(op, OP | "app.info")
}

pub(crate) fn moved_away_error(op: &str) -> ApiError {
    ApiError::of(
        code::PROFILE_UNREADABLE,
        format!("{op}: this profile moved into the app group's folder"),
    )
}

/// The app group's folder that `dir` lies in (iOS only, and a test's
/// stand-in).
#[cfg(unix)]
fn group_root(dir: &Path) -> Option<PathBuf> {
    seam::root_for(dir).or_else(|| raven_core::paths::ios_app_group_root(dir))
}

/// An op begins on this engine's profile ([`in_use_as`], with what this
/// engine is). Only the engine whose node answers other programs (the
/// tunnel's) holds the move's lock; the app's own engine holds none, as the
/// tunnel's client and as the host of its own node alike: a step of a move
/// runs in the app itself, before its engine opens the profile.
#[cfg(unix)]
pub(crate) fn in_use(
    inner: &Inner,
    op: &str,
) -> Result<Option<raven_core::profile_use::InUse>, ApiError> {
    in_use_as(inner, op, !(crate::node::serves_others() || seam::tunnel()))
}

#[cfg(not(unix))]
pub(crate) fn in_use(_inner: &Inner, _op: &str) -> Result<Option<()>, ApiError> {
    Ok(None)
}

/// An op begins on this engine's profile. In an app group's folder it runs
/// only where the profile's folder is (it would make the folder anew once
/// an undo took the profile back), and:
/// - the engine whose node answers other programs (the tunnel's) holds the
///   move's lock, shared, until what this returns is dropped: no step of a
///   move runs under its op, and none of its ops under a step
///   (`profile_use::in_use_under`; a step is waited for a moment);
/// - the app's own engine (`client`: the tunnel's client, or the host of
///   its own node while Keep watch is off) holds nothing: no step runs
///   beside it (a step runs in that same app, before its engine opens the
///   profile), and iOS ends a suspended app that holds a lock in the
///   group's folder;
/// - `node.stop` holds nothing in either: a step must not hold a stop off.
///
/// Refused as `PROFILE_UNREADABLE` (the profile is being moved, or is not
/// there). `Ok(None)`: nothing to hold (not a profile in a group's folder,
/// or an op that opens none).
#[cfg(unix)]
fn in_use_as(
    inner: &Inner,
    op: &str,
    client: bool,
) -> Result<Option<raven_core::profile_use::InUse>, ApiError> {
    use raven_core::profile_use::{in_use_under, NotNow, CALL_WAIT};
    // The move's own op, and what opens no profile.
    if matches!(op, OP | "app.info") {
        return Ok(None);
    }
    let Ok(dir) = inner.data_dir() else {
        return Ok(None);
    };
    let Some(root) = inner.moved.group_root.get_or_init(|| group_root(dir)) else {
        return Ok(None);
    };
    let not_now = |why: NotNow| {
        let code = if why == NotNow::Lock {
            code::INTERNAL
        } else {
            code::PROFILE_UNREADABLE
        };
        ApiError::of(code, format!("{op}: {}", why.words()))
    };
    // The node's stop holds nothing either: a step must not hold it off (a
    // node that cannot be stopped runs on). As every op, it runs only where
    // the folder is (its way through the engine could make the folder).
    if client || op == "node.stop" {
        return if std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
            Ok(None)
        } else {
            Err(not_now(NotNow::NotThere))
        };
    }
    in_use_under(root, dir, CALL_WAIT)
        .map(Some)
        .map_err(not_now)
}

/// The steps of a move and of its way back.
fn is_step(step: &str) -> bool {
    matches!(step, "state" | "move" | "finish" | "undo" | "back" | "look")
}

fn not_a_step() -> ApiError {
    ApiError::bad_request(format!(
        "{OP}: \"step\" is state, move, finish, undo, back or look"
    ))
}

fn text<'a>(args: &'a Args, key: &str) -> Result<&'a str, ApiError> {
    args.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ApiError::bad_request(format!("{OP}: \"{key}\" is missing")))
}

impl Inner {
    pub(crate) fn profile_move(&self, args: &Args) -> OpResult {
        let step = text(args, "step")?;
        let to = std::path::PathBuf::from(text(args, "to")?);
        let group = text(args, "group")?;
        if !is_step(step) {
            return Err(not_a_step());
        }
        // A client of the tunnel's node never moves the profile it reads.
        if crate::node::node_elsewhere() {
            return Err(ApiError::of(
                code::NOT_AVAILABLE_YET,
                format!("{OP}: not as the client of Keep watch's node"),
            ));
        }
        let from = self.data_dir()?.to_path_buf();
        move_here(&self.moved, &from, &to, step, group)
    }
}

/// [`Moved::away`] after a step: `was` before it, `changes` for a step that
/// may change the folders (not `state`), `untouched` as the folders say now
/// (`profile_move::untouched`; `None`: they cannot be told). The profile
/// away: set. In its old place (or none at all): what a changing step had
/// set for its own length is taken back (an undo opens the profile again),
/// and `state` changes nothing. Not to be told: as it was.
#[cfg(any(test, target_os = "ios"))]
fn flag_after(was: bool, changes: bool, untouched: Option<bool>) -> bool {
    match untouched {
        Some(false) => true,
        Some(true) if changes => false,
        Some(true) | None => was,
    }
}

/// Whether a step of the move runs in this build, before anything of it
/// does: `ios`, a build for iOS (or a unit test's stand-in for one,
/// [`on_ios`]); `live`, Keep watch's gate (raven-core
/// `keep_watch_gate::keep_watch_live`), asked on iOS only and only for a
/// step it holds back ([`gated`]). Off iOS there is no move
/// ([`not_in_this_build`]); on iOS a closed gate refuses `move` with its
/// hold, as `NOT_AVAILABLE_YET` too (the app reads the code only).
fn available(ios: bool, step: &str, live: impl FnOnce() -> bool) -> Result<(), ApiError> {
    if !ios {
        return Err(not_in_this_build());
    }
    if gated(step) && !live() {
        return Err(ApiError::of(
            code::NOT_AVAILABLE_YET,
            format!("{OP}: {}", raven_core::keep_watch_gate::KEEP_WATCH_HOLD),
        ));
    }
    Ok(())
}

/// The steps Keep watch's gate holds back: `move`, the one step that takes
/// a profile into the group's folder, and any step of tomorrow. The others
/// only look or lead home: `state` and `look` change no place (`look`
/// copies a key the shared group lost, for a profile already in its
/// folder), `finish` removes the old copy of a profile already moved,
/// `undo` and `back` take the profile into the app's container again. A
/// gate closed after a move (a debug build's switch, or a release build:
/// its gate is shut since 2026-11-29) so still lets the app's way back run
/// as it does with the gate open: `undo` (it refuses a profile the tunnel's
/// node used), then `finish` and `back`. raven-core's move asks the gate
/// itself too (`profile_move::move_with`); this check comes first and gives
/// the app its code, which `run_step` gives the core's own refusal too.
fn gated(step: &str) -> bool {
    !matches!(step, "state" | "finish" | "undo" | "back" | "look")
}

/// A build for iOS; on a unit test's thread also the stand-in for one
/// ([`seam`]).
fn on_ios() -> bool {
    #[cfg(unix)]
    {
        cfg!(target_os = "ios") || seam::looks()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// One step of the move on this engine's profile: refused unless
/// [`available`]. The steps themselves are iOS's (its keychain): a unit
/// test's stand-in for iOS that the gate lets through gets
/// [`not_in_this_build`] from them.
fn move_here(moved: &Moved, from: &Path, to: &Path, step: &str, group: &str) -> OpResult {
    available(on_ios(), step, raven_core::keep_watch_gate::keep_watch_live)?;
    #[cfg(target_os = "ios")]
    {
        move_on_ios(moved, from, to, step, group)
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = (moved, from, to, step, group);
        Err(not_in_this_build())
    }
}

/// One step at a time in this process (an engine's, or the launch's).
#[cfg(target_os = "ios")]
static STEP: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "ios")]
fn move_on_ios(moved: &Moved, from: &Path, to: &Path, step: &str, group: &str) -> OpResult {
    use raven_core::profile_move as pm;
    let _one = STEP.lock().unwrap_or_else(|p| p.into_inner());
    let was = moved.away();
    let changes = step != "state";
    // No other op while a step runs, of this engine or another of the
    // process; taken back when the step ends, however it ends.
    struct Runs;
    impl Drop for Runs {
        fn drop(&mut self) {
            STEP_RUNS.store(false, Ordering::SeqCst);
        }
    }
    let _runs = changes.then(|| {
        moved.away.store(true, Ordering::SeqCst);
        STEP_RUNS.store(true, Ordering::SeqCst);
        Runs
    });
    let done = run_step(from, to, step, group);
    moved.away.store(
        flag_after(was, changes, pm::untouched(from, to)),
        Ordering::SeqCst,
    );
    done
}

/// One step of the move, and its answer.
#[cfg(target_os = "ios")]
fn run_step(from: &Path, to: &Path, step: &str, group: &str) -> OpResult {
    use raven_core::keep_watch_gate::KEEP_WATCH_HOLD;
    use raven_core::profile_move::{self as pm, MoveError};
    use serde_json::json;
    let done = match step {
        "move" => pm::move_profile(from, to, group),
        "finish" => pm::finish(from, to, group),
        "undo" => pm::undo(from, to, group),
        "back" => pm::back(from, to, group),
        "look" => pm::look(from, to, group),
        _ => pm::stage(from, to).map(|stage| pm::Report {
            stage,
            files: 0,
            bytes: 0,
            copied: 0,
            already: 0,
            removed: 0,
            one_step: false,
        }),
    };
    match done {
        Ok(report) => Ok(json!({
            "stage": report.stage.as_str(),
            "files": report.files,
            "bytes": report.bytes,
            "keys_copied": report.copied,
            "keys_already": report.already,
            "keys_removed": report.removed,
            "one_step": report.one_step,
        })),
        // raven-core's own refusal while Keep watch's gate is shut (a path
        // that did not ask `available` first): the code `available` gives.
        Err(MoveError::Refused(why)) if why == KEEP_WATCH_HOLD => Err(ApiError::of(
            code::NOT_AVAILABLE_YET,
            format!("{OP}: {why}"),
        )),
        Err(MoveError::Refused(why)) => Err(ApiError::of(
            code::BAD_REQUEST,
            format!("{OP} {step}: refused: {why}"),
        )),
        Err(MoveError::Stopped(why)) => Err(ApiError::internal(format!(
            "{OP} {step}: stopped, run it again: {why}"
        ))),
    }
}

/// Off iOS: no move (its keys are the iOS keychain's).
fn not_in_this_build() -> ApiError {
    ApiError::of(
        code::NOT_AVAILABLE_YET,
        format!("{OP}: Keep watch's move, in builds for iOS only"),
    )
}

/// `raven_profile_move` (ffi.rs): one step of a profile's move at the app's
/// launch, before any engine of this process exists, so that none is bound
/// to the place the profile leaves and the launch goes on in the new one.
/// `{"step", "from", "to", "group"}` in (the profile's old place, in the
/// app's container, is named here: no engine says it), the op's envelope
/// out. Refused once this process has an engine (`engine_made`): its ops
/// may be under way on the profile. Builds for iOS only, its `move` behind
/// Keep watch's gate, as the op ([`available`]).
pub(crate) fn call_at_launch(request_json: &str, engine_made: bool) -> String {
    let answer = (|| -> OpResult {
        let request: serde_json::Value = serde_json::from_str(request_json)
            .map_err(|_| ApiError::bad_request(format!("{OP}: the request is not JSON")))?;
        let args = request
            .as_object()
            .map(Args)
            .ok_or_else(|| ApiError::bad_request(format!("{OP}: the request is not an object")))?;
        let step = text(&args, "step")?;
        let (from, to) = (
            std::path::PathBuf::from(text(&args, "from")?),
            std::path::PathBuf::from(text(&args, "to")?),
        );
        let group = text(&args, "group")?;
        if !is_step(step) {
            return Err(not_a_step());
        }
        if engine_made {
            return Err(ApiError::of(
                code::NOT_AVAILABLE_YET,
                format!("{OP}: only before this launch's first call of the engine"),
            ));
        }
        step_at_launch(&from, &to, step, group)
    })();
    let envelope = match answer {
        Ok(result) => crate::envelope::success(result),
        Err(e) => crate::envelope::failure(&e),
    };
    serde_json::to_string(&envelope).unwrap_or_else(|_| crate::LAST_RESORT.to_owned())
}

/// One step at the launch: refused unless [`available`], as
/// [`move_here`].
fn step_at_launch(from: &Path, to: &Path, step: &str, group: &str) -> OpResult {
    available(on_ios(), step, raven_core::keep_watch_gate::keep_watch_live)?;
    #[cfg(target_os = "ios")]
    {
        let _one = STEP.lock().unwrap_or_else(|p| p.into_inner());
        run_step(from, to, step, group)
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = (from, to, step, group);
        Err(not_in_this_build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Inner;
    use serde_json::{json, Value};

    /// Once the profile left, only the move itself and what this build is
    /// still answer; before, everything does.
    #[test]
    fn after_the_move_only_the_move_and_app_info_answer() {
        for op in [
            "profile.state",
            "identity.me",
            "node.start",
            "messages.send",
            "no.such",
        ] {
            assert!(refused_when(true, op), "{op}");
            assert!(!refused_when(false, op), "{op}");
        }
        for op in [OP, "app.info"] {
            assert!(!refused_when(true, op), "{op}");
        }
        assert_eq!(
            moved_away_error("identity.me").code,
            code::PROFILE_UNREADABLE
        );
    }

    /// The flag after a step, by what the folders say.
    #[test]
    fn the_flag_follows_the_folders_after_a_step() {
        // The profile away: set, whatever the step and whatever it was.
        for (was, changes) in [(false, true), (false, false), (true, true), (true, false)] {
            assert!(flag_after(was, changes, Some(false)));
        }
        // In its old place after a changing step (an undo, a move refused
        // with nothing changed): open again.
        assert!(!flag_after(false, true, Some(true)));
        assert!(!flag_after(true, true, Some(true)));
        // `state` changes nothing; nor does a step whose places cannot be
        // told (a folder they should lie in is missing).
        for was in [false, true] {
            assert_eq!(flag_after(was, false, Some(true)), was);
            assert_eq!(flag_after(was, false, None), was);
            assert_eq!(flag_after(was, true, None), was);
        }
    }

    /// The launch's own entry (`raven_profile_move`): a request that lacks a
    /// field or names another step is refused first, then one that comes
    /// after the process's engine was made; off iOS the move is not there
    /// at all, in a release build as in a debug one.
    #[test]
    fn the_move_at_launch_comes_before_the_engine_and_names_its_places() {
        let ask = |request: Value, engine_made: bool| -> (bool, String, String) {
            let answer: Value =
                serde_json::from_str(&call_at_launch(&request.to_string(), engine_made)).unwrap();
            (
                answer["ok"] == true,
                answer["error"]["code"].as_str().unwrap_or("").to_owned(),
                answer["error"]["detail"].as_str().unwrap_or("").to_owned(),
            )
        };
        let full =
            json!({"step": "state", "from": "/c/x", "to": "/g/x", "group": "group.app.test"});
        for lacking in ["step", "from", "to", "group"] {
            let mut request = full.clone();
            request.as_object_mut().unwrap().remove(lacking);
            assert_eq!(ask(request, false).1, code::BAD_REQUEST, "{lacking}");
        }
        let mut other = full.clone();
        other["step"] = json!("copy");
        assert_eq!(ask(other, false).1, code::BAD_REQUEST);
        for not_json in ["", "[]", "\"move\""] {
            let answer: Value = serde_json::from_str(&call_at_launch(not_json, false)).unwrap();
            assert_eq!(answer["error"]["code"], code::BAD_REQUEST, "{not_json}");
        }
        let (ok, code_said, detail) = ask(full.clone(), true);
        assert!(!ok && code_said == code::NOT_AVAILABLE_YET);
        assert!(
            detail.contains("before this launch's first call"),
            "{detail}"
        );
        let (ok, code_said, detail) = ask(full.clone(), false);
        assert!(!ok && code_said == code::NOT_AVAILABLE_YET);
        assert!(detail.contains("iOS only"), "{detail}");
        // Every step of the move and of its way back is known by its name.
        for step in ["state", "move", "finish", "undo", "back", "look"] {
            let mut request = full.clone();
            request["step"] = json!(step);
            assert_eq!(ask(request, false).1, code::NOT_AVAILABLE_YET, "{step}");
        }
        for step in ["Back", "back ", "back-finish", "return", "Look", ""] {
            let mut request = full.clone();
            request["step"] = json!(step);
            assert_eq!(ask(request, false).1, code::BAD_REQUEST, "{step:?}");
        }
    }

    /// Off iOS the op is not there, whatever Keep watch's gate says; a
    /// request without its arguments or with another step is refused first.
    #[test]
    fn off_ios_the_move_is_not_there() {
        let inner = Inner::new(Err("no profile in this test".into()));
        let call = |args: Value| -> Value {
            inner.handle(&json!({"v": 1, "op": OP, "args": args}).to_string())
        };
        let code_of = |answer: &Value| answer["error"]["code"].as_str().unwrap_or("").to_owned();
        let full = json!({"step": "state", "to": "/x/y", "group": "group.app.test"});
        assert_eq!(
            code_of(&call(full)),
            code::PROFILE_UNREADABLE,
            "no profile here"
        );
        for args in [
            json!({"to": "/x/y", "group": "g"}),
            json!({"step": "move", "group": "g"}),
            json!({"step": "move", "to": "/x/y"}),
            json!({"step": "copy", "to": "/x/y", "group": "g"}),
        ] {
            assert_eq!(code_of(&call(args.clone())), code::BAD_REQUEST, "{args}");
        }
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let answer = inner.handle(
            &json!({"v": 1, "op": OP, "args": {"step": "move", "to": "/x/y", "group": "g"}})
                .to_string(),
        );
        assert_eq!(code_of(&answer), code::NOT_AVAILABLE_YET);
        assert!(
            answer["error"]["detail"]
                .as_str()
                .is_some_and(|d| d.contains("iOS only")),
            "{answer}"
        );
        assert!(!inner.moved.away());
    }

    /// A step runs only in a build for iOS: off iOS the move is not there
    /// (and the gate is not asked). On iOS Keep watch's gate holds back the
    /// step that takes the profile into the group's folder: a closed gate
    /// refuses `move` (and a step it does not know) with its hold, as
    /// `NOT_AVAILABLE_YET`, the code the app reads; the steps that look or
    /// lead home (`finish` among them: the app's way back needs it) run
    /// whatever it says, and do not ask it.
    #[test]
    fn the_move_needs_ios_and_the_gate_and_the_way_home_needs_ios() {
        use raven_core::keep_watch_gate::KEEP_WATCH_HOLD;
        let all = ["state", "move", "finish", "undo", "back", "look"];
        for step in all {
            for live in [false, true] {
                let mut asked = false;
                let no = available(false, step, || {
                    asked = true;
                    live
                })
                .unwrap_err();
                assert_eq!(no.code, code::NOT_AVAILABLE_YET, "{step} {live}");
                assert!(no.detail.contains("iOS only"), "{}", no.detail);
                assert!(!no.detail.contains(KEEP_WATCH_HOLD), "{}", no.detail);
                assert!(!asked, "the gate was asked off iOS");
            }
        }
        for step in ["move", "forward"] {
            let held = available(true, step, || false).unwrap_err();
            assert_eq!(held.code, code::NOT_AVAILABLE_YET, "{step}");
            assert!(held.detail.starts_with(OP), "{}", held.detail);
            assert!(held.detail.contains(KEEP_WATCH_HOLD), "{}", held.detail);
            assert!(available(true, step, || true).is_ok(), "{step}");
        }
        for step in ["state", "finish", "undo", "back", "look"] {
            let mut asked = false;
            let home = available(true, step, || {
                asked = true;
                false
            });
            assert!(home.is_ok(), "{step}: {home:?}");
            assert!(!asked, "{step} asked the gate");
            assert!(available(true, step, || true).is_ok(), "{step}");
        }
    }

    /// As iOS (this thread's stand-in), with Keep watch's gate shut: the op
    /// and the launch's entry refuse `move` with the gate's hold before any
    /// of it runs; nothing is marked as moved and no step is under way.
    /// `state`, `finish`, `undo`, `back` and `look` go through the shut gate
    /// to the steps, as every step does with the gate open; the steps
    /// themselves only a build for iOS has. Both builds: this thread's
    /// switch at shut, then at open. A debug build follows it, so at open
    /// `move` goes through to the steps too; a release build ignores it and
    /// follows `KEEP_WATCH_PRODUCTION_ENABLED` alone (false: shut), so
    /// `move` is refused with the hold at open as well (review of 95f0d3f,
    /// L3). Switched on again, the const makes a release build expect
    /// `move` through at both.
    #[cfg(unix)]
    #[test]
    fn a_shut_gate_refuses_the_move_before_it_runs_and_lets_the_way_home_through() {
        use raven_core::keep_watch_gate::{
            set_lab_keep_watch_for_this_thread, KEEP_WATCH_HOLD, KEEP_WATCH_PRODUCTION_ENABLED,
        };
        /// This thread's switch back to none when the test ends (the
        /// environment in a debug build, the const in a release build).
        struct Back;
        impl Drop for Back {
            fn drop(&mut self) {
                set_lab_keep_watch_for_this_thread(None);
            }
        }
        let _back = Back;
        let ios = AsIos::new();
        let home = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(home.path().to_path_buf()));
        let to = ios.root.join("Library/Raven");
        let op = |step: &str| -> (String, String) {
            let answer = inner.handle(
                &json!({"v": 1, "op": OP, "args": {"step": step, "to": to, "group": "group.app.test"}})
                    .to_string(),
            );
            (
                answer["error"]["code"].as_str().unwrap_or("").to_owned(),
                answer["error"]["detail"].as_str().unwrap_or("").to_owned(),
            )
        };
        let at_launch = |step: &str| -> (String, String) {
            let request =
                json!({"step": step, "from": home.path(), "to": to, "group": "group.app.test"});
            let answer: Value =
                serde_json::from_str(&call_at_launch(&request.to_string(), false)).unwrap();
            (
                answer["error"]["code"].as_str().unwrap_or("").to_owned(),
                answer["error"]["detail"].as_str().unwrap_or("").to_owned(),
            )
        };
        for on in [false, true] {
            set_lab_keep_watch_for_this_thread(Some(on));
            // A debug build follows this thread's switch; a release build
            // the const alone, whatever the switch says.
            let held = if cfg!(debug_assertions) {
                !on
            } else {
                !KEEP_WATCH_PRODUCTION_ENABLED
            };
            for (code, detail) in [op("move"), at_launch("move")] {
                assert_eq!(code, code::NOT_AVAILABLE_YET, "{on}");
                assert_eq!(
                    detail.contains(KEEP_WATCH_HOLD),
                    held,
                    "switch {on}, KEEP_WATCH_PRODUCTION_ENABLED \
                     {KEEP_WATCH_PRODUCTION_ENABLED}: {detail}"
                );
                assert_eq!(detail.contains("iOS only"), !held, "{on}: {detail}");
            }
            assert!(!inner.moved.away());
            assert!(!STEP_RUNS.load(Ordering::SeqCst));
            assert!(!to.exists());
            for step in ["state", "finish", "undo", "back", "look"] {
                for (code, detail) in [op(step), at_launch(step)] {
                    assert_eq!(code, code::NOT_AVAILABLE_YET, "{on} {step}");
                    assert!(!detail.contains(KEEP_WATCH_HOLD), "{on} {step}: {detail}");
                    assert!(detail.contains("iOS only"), "{on} {step}: {detail}");
                }
            }
            assert!(!inner.moved.away());
            assert!(!STEP_RUNS.load(Ordering::SeqCst));
            assert!(!to.exists());
        }
    }

    /// A folder that stands for an app group's on this thread, the look at
    /// the folders that iOS takes, and both off again when it goes.
    #[cfg(unix)]
    struct AsIos {
        _dir: tempfile::TempDir,
        root: std::path::PathBuf,
    }

    #[cfg(unix)]
    impl AsIos {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(dir.path())
                .unwrap()
                .join("Containers/Shared/AppGroup/1B2C3D4E-5F60-7182-93A4-B5C6D7E8F9A0");
            std::fs::create_dir_all(root.join("Library")).unwrap();
            seam::set(Some(&root), true);
            Self { _dir: dir, root }
        }
    }

    #[cfg(unix)]
    impl Drop for AsIos {
        fn drop(&mut self) {
            seam::set(None, false);
        }
    }

    #[cfg(unix)]
    fn ask(inner: &Inner, op: &str) -> (String, String) {
        let answer = inner.handle(&json!({"v": 1, "op": op, "args": {}}).to_string());
        let error = &answer["error"];
        (
            error["code"].as_str().unwrap_or("").to_owned(),
            error["detail"].as_str().unwrap_or("").to_owned(),
        )
    }

    #[cfg(unix)]
    fn alone(lock: &std::fs::File) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: a file descriptor this test owns.
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    }

    /// Every op of an engine on a profile in an app group's folder goes
    /// through the move's lock: none runs where the profile's folder is not
    /// (and none makes it), none while a step of a move holds the lock, and
    /// what is said names no folder. `app.info` opens no profile and
    /// answers all the same.
    #[cfg(unix)]
    #[test]
    fn an_op_on_a_group_profile_goes_through_the_moves_lock() {
        use raven_core::profile_use::{open_lock, CALL_WAIT, MOVE_LOCK};
        let ios = AsIos::new();
        let profile = ios.root.join("Library/Raven");
        let inner = Inner::new(Ok(profile.clone()));
        for op in [
            "identity.me",
            "profile.state",
            "contacts.list",
            "events.poll",
            "node.stop",
        ] {
            let (code, detail) = ask(&inner, op);
            assert_eq!(code, code::PROFILE_UNREADABLE, "{op}");
            assert!(
                detail.contains("not in the app group's folder"),
                "{op}: {detail}"
            );
            assert!(
                !detail.contains(ios.root.to_str().unwrap()),
                "{op}: {detail}"
            );
        }
        assert!(!profile.exists(), "no op made the folder");
        let info = inner.handle(&json!({"v": 1, "op": "app.info", "args": {}}).to_string());
        assert_eq!(info["ok"], true);
        // The folder there and a step holding the lock: waited for a
        // moment, then refused as being moved.
        std::fs::create_dir(&profile).unwrap();
        let step = open_lock(&ios.root.join(MOVE_LOCK)).unwrap();
        assert!(alone(&step));
        let began = std::time::Instant::now();
        let (code, detail) = ask(&inner, "contacts.list");
        assert_eq!(code, code::PROFILE_UNREADABLE);
        assert!(detail.contains("being moved"), "{detail}");
        assert!(began.elapsed() >= CALL_WAIT - std::time::Duration::from_millis(100));
        drop(step);
        // The lock free: the op runs (whatever it then says is its own).
        let (_, detail) = ask(&inner, "contacts.list");
        assert!(
            !detail.contains("moved") && !detail.contains("folder"),
            "{detail}"
        );
        // The app's own engine (not the tunnel's) holds no lock and waits
        // for none: its op runs under a step's lock too, but still only
        // where the profile's folder is.
        seam::as_the_tunnel(false);
        let step = open_lock(&ios.root.join(MOVE_LOCK)).unwrap();
        assert!(alone(&step));
        let began = std::time::Instant::now();
        let (_, detail) = ask(&inner, "contacts.list");
        assert!(
            !detail.contains("moved") && !detail.contains("folder"),
            "{detail}"
        );
        assert!(began.elapsed() < CALL_WAIT);
        let elsewhere = Inner::new(Ok(ios.root.join("Library/Other")));
        let (code, detail) = ask(&elsewhere, "contacts.list");
        assert_eq!(code, code::PROFILE_UNREADABLE);
        assert!(detail.contains("not in the app group's folder"), "{detail}");
        assert!(!ios.root.join("Library/Other").exists());
    }

    /// The engine that hosts the node holds the move's lock, shared, for as
    /// long as its op runs; the app as that node's client holds nothing in
    /// the group's folder, and runs only where the profile's folder is.
    #[cfg(unix)]
    #[test]
    fn the_nodes_engine_holds_the_lock_and_its_client_holds_none() {
        use raven_core::profile_use::{open_lock, MOVE_LOCK};
        let ios = AsIos::new();
        let profile = ios.root.join("Library/Raven");
        let inner = Inner::new(Ok(profile.clone()));
        let step = open_lock(&ios.root.join(MOVE_LOCK)).unwrap();
        assert!(in_use_as(&inner, "contacts.list", true).is_err());
        assert!(in_use_as(&inner, "contacts.list", false).is_err());
        assert!(!profile.exists());
        std::fs::create_dir(&profile).unwrap();
        // The client: nothing held, a step's lock is free to take.
        let client = in_use_as(&inner, "contacts.list", true).unwrap();
        assert!(client.is_none() && alone(&step));
        // SAFETY: a file descriptor this test owns.
        unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&step), libc::LOCK_UN) };
        // The node's engine: held while the op runs, free after it.
        let held = in_use_as(&inner, "contacts.list", false).unwrap();
        assert!(held.is_some() && !alone(&step));
        drop(held);
        assert!(alone(&step));
        // Neither `profile.move` nor `app.info` holds it, nor the node's
        // stop (a step must not hold that off).
        for op in [OP, "app.info", "node.stop"] {
            assert!(in_use_as(&inner, op, false).unwrap().is_none(), "{op}");
        }
        // A profile outside the group's folder is not held this way.
        let outside = tempfile::tempdir().unwrap();
        let other = Inner::new(Ok(outside.path().join("Raven")));
        assert!(in_use_as(&other, "contacts.list", false).unwrap().is_none());
    }

    /// iOS looks at the folders at an engine's first op: a profile whose
    /// place a move of an earlier launch left (its kept folder beside it)
    /// answers no op but the move's own and `app.info`, and nothing is made
    /// in its place. Off iOS no such look is taken.
    #[cfg(unix)]
    #[test]
    fn a_place_a_move_left_is_not_opened_in_a_later_launch() {
        let dir = tempfile::tempdir().unwrap();
        let place = dir.path().join("Raven");
        std::fs::create_dir(dir.path().join("Raven.kept")).unwrap();
        // Off iOS: the folder beside it closes nothing.
        let desktop = Inner::new(Ok(place.clone()));
        let (_, detail) = ask(&desktop, "contacts.list");
        assert!(!detail.contains("moved"), "{detail}");
        assert!(!desktop.moved.away());
        // As iOS (this thread): refused, by every op that opens a profile.
        let _ios = AsIos::new();
        let before: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        let inner = Inner::new(Ok(place.clone()));
        for op in [
            "contacts.list",
            "identity.me",
            "node.start",
            "chats.pin",
            "contacts.set_looks",
        ] {
            let (code, detail) = ask(&inner, op);
            assert_eq!(code, code::PROFILE_UNREADABLE, "{op}");
            assert!(
                detail.contains("moved into the app group's folder"),
                "{op}: {detail}"
            );
        }
        assert!(inner.moved.away());
        let info = inner.handle(&json!({"v": 1, "op": "app.info", "args": {}}).to_string());
        assert_eq!(info["ok"], true);
        let after: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(
            before.len(),
            after.len(),
            "nothing was made beside the kept folder"
        );
        // A profile in the group's folder is no old place: a move's copy or
        // a way back's kept folder beside it closes nothing for good. Each
        // op is answered by the folder itself, and runs once it is there.
        let group_place = _ios.root.join("Library/Raven");
        for beside in ["Raven.moving", "Raven.kept"] {
            std::fs::create_dir(_ios.root.join("Library").join(beside)).unwrap();
        }
        let tunnel = Inner::new(Ok(group_place.clone()));
        let (code, detail) = ask(&tunnel, "contacts.list");
        assert_eq!(code, code::PROFILE_UNREADABLE);
        assert!(detail.contains("not in the app group's folder"), "{detail}");
        assert!(!tunnel.moved.away());
        std::fs::create_dir(&group_place).unwrap();
        let (_, detail) = ask(&tunnel, "contacts.list");
        assert!(
            !detail.contains("app group's folder") && !detail.contains("moved"),
            "{detail}"
        );
    }

    /// A send the move's checks refuse leaves the photo the app staged as
    /// it is: in the old place of a profile that moved away (nothing opens
    /// that place again), and in a profile a step of the move holds. The
    /// engine makes its guard over the staged file only after these checks
    /// (the review of the staged photo fix, L2). Once the step lets go, the
    /// same send gets past them and its photo goes, as every refused one's.
    #[cfg(unix)]
    #[test]
    fn a_send_the_move_refuses_leaves_its_staged_photo() {
        use raven_core::attachment::store;
        use raven_core::profile_use::{open_lock, MOVE_LOCK};
        let photo = b"\xFF\xD8\xFF a photo as the app wrote it".to_vec();
        let send = |inner: &Inner, path: &Path| -> (String, String) {
            let args = json!({
                "address": "rvn1max", "path": path, "kind": "photo", "mime": "image/jpeg",
                "preview_b64": "/9j/", "width": 800, "height": 600,
            });
            let answer =
                inner.handle(&json!({"v": 1, "op": "attachments.send", "args": args}).to_string());
            let error = &answer["error"];
            (
                error["code"].as_str().unwrap_or("").to_owned(),
                error["detail"].as_str().unwrap_or("").to_owned(),
            )
        };
        let ios = AsIos::new();
        // Moved away: its kept folder lies beside its old place.
        let dir = tempfile::tempdir().unwrap();
        let place = dir.path().join("Raven");
        let staged = store::stage(&place, "photo.jpg").unwrap();
        std::fs::write(&staged, &photo).unwrap();
        std::fs::create_dir(dir.path().join("Raven.kept")).unwrap();
        let away = Inner::new(Ok(place.clone()));
        let (code, detail) = send(&away, &staged);
        assert_eq!(code, code::PROFILE_UNREADABLE);
        assert!(
            detail.contains("moved into the app group's folder"),
            "{detail}"
        );
        assert!(away.moved.away());
        assert!(staged.exists(), "deleted in the old place");
        assert!(store::is_staged(&place, &staged));
        assert_eq!(std::fs::read(&staged).unwrap(), photo);
        // A step of a move holds the profile in the group's folder (the
        // tunnel's engine waits a moment for it, then refuses).
        let profile = ios.root.join("Library/Raven");
        let staged = store::stage(&profile, "photo.jpg").unwrap();
        std::fs::write(&staged, &photo).unwrap();
        let held = Inner::new(Ok(profile.clone()));
        let step = open_lock(&ios.root.join(MOVE_LOCK)).unwrap();
        assert!(alone(&step));
        let (code, detail) = send(&held, &staged);
        assert_eq!(code, code::PROFILE_UNREADABLE);
        assert!(detail.contains("being moved"), "{detail}");
        assert!(staged.exists(), "deleted under the step");
        assert_eq!(std::fs::read(&staged).unwrap(), photo);
        // The step done: past the move's checks, refused further on (here
        // for want of an identity), and the photo goes.
        drop(step);
        let (code, detail) = send(&held, &staged);
        assert!(
            !code.is_empty() && !detail.contains("moved"),
            "{code}: {detail}"
        );
        assert!(!staged.exists(), "the photo stayed after a refused send");
    }
}

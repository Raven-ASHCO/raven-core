//! The Keep watch gate (docs/IOS.md 8.2): the profile's move into the folder
//! of the app group the iPhone app shares with its packet tunnel extension,
//! its keys into that group's keychain access group ([`crate::profile_move`];
//! raven-client's op `profile.move` and its C entry `raven_profile_move`).
//! Builds for iOS only have the move: every other build answers that it is
//! not there, whatever this gate says. The way back is not behind it.
//!
//! Off in release builds. The owner switched it on for release builds on
//! 2026-11-28 and off again on 2026-11-29: the store version of the iPhone
//! app ships without Keep watch for now (the owner's decision). A debug
//! build for iOS has the move, as in the lab rounds of November 2026 on two
//! iPhones (the tunnel's node with the app closed and suspended, trial
//! profiles and the owner's own moved into the group's folder and back),
//! unless `RAVEN_LAB_KEEP_WATCH=0` closes it. Unlike the house's
//! [`crate::pair_init::lab_gate`], the debug build needs no lab word to
//! open it: the owner's iPhones run Keep watch in debug lab builds. A
//! release build reads no variable.
//!
//! No security notice can hold it: it has no feature id of its own
//! (`crate::suite_registry`). One advisory names at most 64 entries
//! (RAVEN_SECURITY_ADVISORY_V1 §3.1, `entry_count` 0..=64) and the registry
//! already has 64 ids, so a 65th would leave no advisory able to name
//! every id; that is the owner's to decide (a larger advisory is a change
//! of the frozen format). In a release build nothing remote closes any gate
//! anyway while advisories are off (`ADVISORY_PRODUCTION_ENABLED = false`).
//!
//! A closed gate refuses the one step that takes a profile into the group's
//! folder (`move`), in raven-client and in the move itself
//! (`crate::profile_move`, before it touches anything), so a caller that
//! does not ask the gate first is refused too; before the switch-on of
//! 2026-11-28 a release build refused every step. The look at the stage,
//! the removal of the old copy, the undo, the way back and the look at the
//! keys (`state`, `finish`, `undo`, `back`, `look`) run whatever it says,
//! so closing it again never keeps a moved profile from coming home
//! (raven-client `watch_move::gated`; the app's way back for a profile the
//! tunnel's node used runs `undo`, `finish` and `back`). What it does not
//! gate, as before: the node in the tunnel and its socket file
//! (`RAVEN_NODE_SERVES_SOCKET`), the app's engine as that node's client
//! (`RAVEN_NODE_MODE=external`) and the shared keychain access group
//! (`RAVEN_KEYCHAIN_ACCESS_GROUP`), which the app chooses for each of its
//! programs in every build.

/// Hard enable for Keep watch's profile move in release builds (iOS). Off:
/// the owner's decision of 2026-11-29 (the store version ships without Keep
/// watch for now); on from 2026-11-28 until then.
pub const KEEP_WATCH_PRODUCTION_ENABLED: bool = false;

/// The Keep watch gate's debug lab switch: "0" closes it; a debug build is
/// open without it.
pub const LAB_KEEP_WATCH: &str = "RAVEN_LAB_KEEP_WATCH";

/// The refusal `move` gives while the gate is closed (raven-client
/// `watch_move::gated`: the other steps lead home and run): in every
/// release build, and in a debug build with the close switch.
pub const KEEP_WATCH_HOLD: &str = "KEEP_WATCH_HOLD: Keep watch's profile move is closed in this \
    process (release builds, KEEP_WATCH_PRODUCTION_ENABLED=false, or a debug build with \
    RAVEN_LAB_KEEP_WATCH=0)";

thread_local! {
    static KEEP_WATCH_LAB: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Keep watch's move is live: in a release build the const alone (off); in
/// a debug build this thread's override, else open unless
/// `RAVEN_LAB_KEEP_WATCH=0` closes it ([`live_value`]).
pub fn keep_watch_live() -> bool {
    if !cfg!(debug_assertions) {
        return KEEP_WATCH_PRODUCTION_ENABLED;
    }
    KEEP_WATCH_LAB
        .with(std::cell::Cell::get)
        .unwrap_or_else(|| {
            let set = std::env::var(LAB_KEEP_WATCH).ok();
            live_value(true, set.as_deref())
        })
}

/// [`keep_watch_live`] from its inputs, the thread's override aside: a
/// release build (`debug` false) follows the const and reads no switch; a
/// debug build is open unless the switch is exactly "0".
pub(crate) fn live_value(debug: bool, switch: Option<&str>) -> bool {
    if !debug {
        return KEEP_WATCH_PRODUCTION_ENABLED;
    }
    switch != Some("0")
}

/// In-process tests switch Keep watch's move on or off for the current
/// thread only; `None` goes back to the environment (open unless
/// `RAVEN_LAB_KEEP_WATCH=0`). Ignored in release builds, which follow the
/// const alone.
#[doc(hidden)]
pub fn set_lab_keep_watch_for_this_thread(on: Option<bool>) {
    KEEP_WATCH_LAB.with(|c| c.set(on));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`the_lab_switch_closes_the_gate_in_a_debug_build`]'s child: run
    /// only by it, with the switch in its environment.
    const CHILD: &str = "RAVEN_KEEP_WATCH_GATE_CHILD";

    /// The documented close switch itself, through [`keep_watch_live`]: a
    /// copy of this test binary runs [`keep_watch_gate_child`] with
    /// `RAVEN_LAB_KEEP_WATCH` set (the environment is the whole process's,
    /// so no debug test here may set it). "0" closes the gate in a debug build,
    /// "1" and no switch leave it open; a release build reads no switch and
    /// keeps it shut.
    #[test]
    fn the_lab_switch_closes_the_gate_in_a_debug_build() {
        let module = module_path!();
        let module = module.split_once("::").map_or(module, |(_, rest)| rest);
        let debug = cfg!(debug_assertions);
        for (value, want) in [(Some("0"), false), (Some("1"), debug), (None, debug)] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    &format!("{module}::keep_watch_gate_child"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, if want { "on" } else { "off" })
                .env_remove(LAB_KEEP_WATCH)
                .env_remove(crate::pair_init::LAB_TEST_A);
            if let Some(v) = value {
                child.env(LAB_KEEP_WATCH, v);
            }
            let out = child.output().unwrap();
            assert!(out.status.success(), "{value:?}: {out:?}");
            // `--exact` on a renamed child would run nothing and pass.
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(said.contains("running 1 test"), "{value:?}: {said}");
            assert!(said.contains("the gate as asked"), "{value:?}: {said}");
        }
    }

    #[test]
    fn keep_watch_gate_child() {
        let Ok(want) = std::env::var(CHILD) else {
            return;
        };
        assert_eq!(keep_watch_live(), want == "on", "{want}");
        println!("the gate as asked: {want}");
    }

    #[test]
    fn keep_watch_production_flag_is_off() {
        const {
            assert!(!KEEP_WATCH_PRODUCTION_ENABLED);
        }
    }

    #[test]
    fn hold_names_the_flag_and_the_close_switch() {
        assert!(KEEP_WATCH_HOLD.starts_with("KEEP_WATCH_HOLD:"));
        assert!(KEEP_WATCH_HOLD.contains("KEEP_WATCH_PRODUCTION_ENABLED=false"));
        assert!(KEEP_WATCH_HOLD.contains("RAVEN_LAB_KEEP_WATCH=0"));
        assert!(KEEP_WATCH_HOLD.contains("release builds"));
        assert!(!KEEP_WATCH_HOLD.contains("have it on"));
        assert!(!KEEP_WATCH_HOLD.contains("lab-only"));
        // No notice can hold it (no feature id): the text claims none.
        assert!(!KEEP_WATCH_HOLD.contains("security notice"));
    }

    /// The rule itself: a release build follows the const (shut) whatever
    /// the switch says; a debug build is open unless the switch is exactly
    /// "0" (a word that only looks like it, or a lab word, leaves it open).
    #[test]
    fn the_gate_is_shut_in_release_and_open_in_debug_unless_closed() {
        for switch in [None, Some("0"), Some("1"), Some("yes")] {
            assert!(!live_value(false, switch), "{switch:?}");
        }
        assert!(!live_value(true, Some("0")));
        for switch in [None, Some("1"), Some("00"), Some(" 0"), Some("")] {
            assert!(live_value(true, switch), "{switch:?}");
        }
    }

    /// A gate that is off in release builds, in both builds: a release
    /// build follows the const and reads no switch ("1" does not open it
    /// there, nor does this thread's switch; CI's "every switch set" step
    /// sets the variable to "1"); a debug build follows this thread's
    /// switch first, then exactly its environment (the switch set to "0"
    /// closes it, anything else leaves it open, the Lab Test A unlock changes
    /// nothing), and changes none of it (the other tests share it).
    #[test]
    fn keep_watch_close_switch_is_inert_in_release_builds() {
        let pinned = KEEP_WATCH_PRODUCTION_ENABLED;
        set_lab_keep_watch_for_this_thread(Some(false));
        let shut_here = keep_watch_live();
        set_lab_keep_watch_for_this_thread(Some(true));
        let open_here = keep_watch_live();
        set_lab_keep_watch_for_this_thread(None);
        if !cfg!(debug_assertions) {
            // Edition 2021: a plain call. No release test needs it unset.
            std::env::set_var(LAB_KEEP_WATCH, "1");
            assert_eq!(
                keep_watch_live(),
                pinned,
                "the switch opened the gate in a release build"
            );
            assert_eq!(
                (shut_here, open_here),
                (pinned, pinned),
                "this thread's switch moved the gate in a release build"
            );
            return;
        }
        assert!(!shut_here, "this thread's switch did not close the gate");
        assert!(open_here, "this thread's switch did not open it");
        let set = std::env::var(LAB_KEEP_WATCH).ok();
        assert_eq!(keep_watch_live(), set.as_deref() != Some("0"));
    }
}

//! The Keep watch gate (docs/IOS.md 8.2): the profile's move into the folder
//! of the app group the iPhone app shares with its packet tunnel extension,
//! its keys into that group's keychain access group ([`crate::profile_move`];
//! raven-client's op `profile.move` and its C entry `raven_profile_move`).
//! Builds for iOS only have the move: every other build answers that it is
//! not there, whatever this gate says. The way back is not behind it.
//!
//! Switched on in release builds for iOS by the owner's decision of
//! 2026-11-28, after the lab rounds of November 2026 on two iPhones (debug
//! builds: the tunnel's node with the app closed and suspended, and trial
//! profiles moved into the group's folder and back); not independently
//! reviewed, and no release build has run it on a phone yet. A debug build
//! closes it again with `RAVEN_LAB_KEEP_WATCH=0` ([`crate::pair_init::lab_gate`]);
//! a release build reads no variable.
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
//! folder (`move`); before the switch-on a release build refused every
//! step. The look at the stage, the removal of the old copy, the undo, the
//! way back and the look at the keys (`state`, `finish`, `undo`, `back`,
//! `look`) run whatever it says, so closing it again never keeps a moved
//! profile from coming home (raven-client `watch_move::gated`; the app's way
//! back for a profile the tunnel's node used runs `undo`, `finish` and
//! `back`). What it does not gate, as before: the node in the tunnel and its socket file
//! (`RAVEN_NODE_SERVES_SOCKET`), the app's engine as that node's client
//! (`RAVEN_NODE_MODE=external`) and the shared keychain access group
//! (`RAVEN_KEYCHAIN_ACCESS_GROUP`), which the app chooses for each of its
//! programs in every build.

/// Hard enable for Keep watch's profile move (iOS). Switched on by the
/// owner's decision of 2026-11-28 after the November lab rounds on two
/// iPhones; not independently reviewed.
pub const KEEP_WATCH_PRODUCTION_ENABLED: bool = true;

/// The Keep watch gate's debug lab switch: "0" closes it.
pub const LAB_KEEP_WATCH: &str = "RAVEN_LAB_KEEP_WATCH";

/// The refusal `move` gives while the gate is closed (raven-client
/// `watch_move::gated`: the other steps lead home and run): since the
/// 2026-11-28 switch-on only a debug build closes it.
pub const KEEP_WATCH_HOLD: &str = "KEEP_WATCH_HOLD: Keep watch's profile move is closed in this \
    process (a debug build with RAVEN_LAB_KEEP_WATCH=0); release builds for iOS have it on \
    (KEEP_WATCH_PRODUCTION_ENABLED=true)";

thread_local! {
    static KEEP_WATCH_LAB: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Keep watch's move is live: the const (a release build follows it alone),
/// or in a debug build this thread's override, else the const unless
/// `RAVEN_LAB_KEEP_WATCH=0` closes it.
pub fn keep_watch_live() -> bool {
    let over = if cfg!(debug_assertions) {
        KEEP_WATCH_LAB.with(std::cell::Cell::get)
    } else {
        None
    };
    over.unwrap_or_else(|| {
        crate::pair_init::lab_gate(KEEP_WATCH_PRODUCTION_ENABLED, LAB_KEEP_WATCH)
    })
}

/// In-process tests switch Keep watch's move on or off for the current
/// thread only; `None` goes back to the const and the environment. Ignored
/// in release builds.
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
    /// "1" and no switch leave it on; a release build reads no switch.
    #[test]
    fn the_lab_switch_closes_the_gate_in_a_debug_build() {
        let module = module_path!();
        let module = module.split_once("::").map_or(module, |(_, rest)| rest);
        for (value, want) in [
            (Some("0"), !cfg!(debug_assertions)),
            (Some("1"), true),
            (None, true),
        ] {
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
    fn keep_watch_production_flag_is_on() {
        const {
            assert!(KEEP_WATCH_PRODUCTION_ENABLED);
        }
    }

    #[test]
    fn hold_names_the_flag_and_the_close_switch() {
        assert!(KEEP_WATCH_HOLD.starts_with("KEEP_WATCH_HOLD:"));
        assert!(KEEP_WATCH_HOLD.contains("KEEP_WATCH_PRODUCTION_ENABLED=true"));
        assert!(KEEP_WATCH_HOLD.contains("RAVEN_LAB_KEEP_WATCH=0"));
        assert!(KEEP_WATCH_HOLD.contains("release builds for iOS have it on"));
        assert!(!KEEP_WATCH_HOLD.contains("lab-only"));
        assert!(!KEEP_WATCH_HOLD.contains("debug builds for iOS only"));
        // No notice can hold it (no feature id): the text claims none.
        assert!(!KEEP_WATCH_HOLD.contains("security notice"));
    }

    /// A gate that is on in release builds, in both builds: a release build
    /// follows the const and reads no switch ("0" does not close it there,
    /// nor does this thread's switch; CI's "every switch set" step sets the
    /// variable to "1"); a debug build follows this thread's switch first
    /// (shut, the gate is shut, whatever the const), then exactly its
    /// environment (the switch set to "0" closes it, the Lab Test A unlock
    /// changes nothing), and changes none of it (the other tests share it).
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
            std::env::set_var(LAB_KEEP_WATCH, "0");
            assert_eq!(
                keep_watch_live(),
                pinned,
                "the switch closed the gate in a release build"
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
        let want = crate::pair_init::lab_gate_value(
            true,
            KEEP_WATCH_PRODUCTION_ENABLED,
            crate::pair_init::lab_test_a_enabled(),
            set.as_deref(),
        );
        assert_eq!(keep_watch_live(), want);
        assert!(!crate::pair_init::lab_gate_value(
            true,
            KEEP_WATCH_PRODUCTION_ENABLED,
            true,
            Some("0")
        ));
    }
}

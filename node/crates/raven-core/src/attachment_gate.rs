//! The attachments gate (`docs/design/2026-11-attachments.md` §22, phase
//! 1b): sending and opening photos, voice notes and files, with their
//! chunks on live links (`RVNATT/1` offers a node makes, `RAX1` frames,
//! link caps bit 12, the attachment store, the app operations).
//!
//! Switched on in release builds on 2026-11-28, by the owner's decision,
//! after the field rounds W6 to W10 (debug builds with the lab switches on:
//! photos between two Macs, a Windows laptop and two iPhones, on one
//! network and over Tor); not independently reviewed. Phase 1a (every build
//! keeps an offer and shows a line of words, [`crate::attachment::shown`])
//! has no gate. A debug build closes it again with
//! `RAVEN_LAB_ATTACHMENTS=0` ([`crate::pair_init::lab_gate`]); a release
//! build reads no variable. A security notice could hold
//! `feature/attachments` (close only), but only while the advisory gate is
//! live ([`crate::suite_policy::hold_allows`]): that is a debug build with
//! `RAVEN_LAB_ADVISORY=1` and `RAVEN_LAB_TEST_A=1`. Nothing remote can close
//! the gates in a release build while advisories are off
//! (`ADVISORY_PRODUCTION_ENABLED = false`).
//!
//! A release build takes, fetches, serves and makes photos and profile
//! pictures only ([`kind_live`]): no app sends a voice note or a file yet,
//! so a friend's stays as it came, as phase 1a keeps it.

/// Hard enable for attachments (phase 1b). Switched on 2026-11-28 after the
/// field rounds W6 to W10; not independently reviewed.
pub const ATTACHMENTS_PRODUCTION_ENABLED: bool = true;

/// The attachments gate's debug lab switch: "0" closes it.
pub const LAB_ATTACHMENTS: &str = "RAVEN_LAB_ATTACHMENTS";

/// The refusal every attachment entry point gives while the gate is closed:
/// since the 2026-11-28 switch-on only a debug build closes it (its lab
/// switch, or a security notice while advisories are on there).
pub const ATTACHMENTS_HOLD: &str = "ATTACHMENTS_HOLD: photos, voice messages and files are \
    closed in this process (a debug build with RAVEN_LAB_ATTACHMENTS=0, or a security notice in \
    a debug build with advisories on); release builds have photos on \
    (ATTACHMENTS_PRODUCTION_ENABLED=true), and nothing remote can close them there while \
    advisories are off";

thread_local! {
    static ATTACHMENTS_LAB: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Attachments are live: the const (a release build follows it alone), or
/// in a debug build this thread's override, else the const unless
/// `RAVEN_LAB_ATTACHMENTS=0` closes it; unless a security notice holds
/// `feature/attachments`, which only a build with advisories on reads (a
/// release build has them off).
pub fn attachments_live() -> bool {
    let over = if cfg!(debug_assertions) {
        ATTACHMENTS_LAB.with(std::cell::Cell::get)
    } else {
        None
    };
    over.unwrap_or_else(|| {
        crate::pair_init::lab_gate(ATTACHMENTS_PRODUCTION_ENABLED, LAB_ATTACHMENTS)
    }) && crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_ATTACHMENTS)
}

/// In-process tests switch attachments on or off for the current thread
/// only; `None` goes back to the const and the environment. Ignored in
/// release builds.
#[doc(hidden)]
pub fn set_lab_attachments_for_this_thread(on: Option<bool>) {
    ATTACHMENTS_LAB.with(|c| c.set(on));
}

/// This thread's override ([`set_lab_attachments_for_this_thread`]), for a
/// test that hands work to another thread.
#[doc(hidden)]
pub fn lab_attachments_for_this_thread() -> Option<bool> {
    ATTACHMENTS_LAB.with(std::cell::Cell::get)
}

thread_local! {
    static RELEASE_KINDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The kinds of attachment this build takes, keeps, fetches by itself,
/// serves and makes while attachments are live ([`attachments_live`]): a
/// release build photos and profile pictures only (the owner's decision of
/// 2026-11-28: voice notes and files have no sending side in an app yet); a
/// debug build every kind, for the lab and its tests. An offer of another
/// kind is kept as it came, as with the gate shut: an app shows it as
/// `needs_update`.
pub fn kind_live(kind: crate::attachment::offer::Kind) -> bool {
    let debug = cfg!(debug_assertions) && !RELEASE_KINDS.with(std::cell::Cell::get);
    kind_live_in(debug, kind)
}

/// [`kind_live`] in a build with (`debug`) or without debug assertions.
pub fn kind_live_in(debug: bool, kind: crate::attachment::offer::Kind) -> bool {
    use crate::attachment::offer::Kind;
    debug || matches!(kind, Kind::Photo | Kind::Profile)
}

/// In-process tests give the current thread a release build's kinds
/// ([`kind_live`]); `false` goes back to the build's own. A release build
/// has them always.
#[doc(hidden)]
pub fn set_release_kinds_for_this_thread(on: bool) {
    RELEASE_KINDS.with(|c| c.set(on));
}

/// This thread's release kinds ([`set_release_kinds_for_this_thread`]),
/// for a test that hands work to another thread.
#[doc(hidden)]
pub fn release_kinds_for_this_thread() -> bool {
    RELEASE_KINDS.with(std::cell::Cell::get)
}

/// Hard enable for profile pictures
/// (`docs/design/2026-11-profile-pictures.md` §23): setting one, sending it
/// to verified friends, and taking and showing theirs. Switched on
/// 2026-11-28 after the field rounds W7, W8 and W10; not independently
/// reviewed. A picture travels as an attachment, so this gate is never open
/// while the attachments gate is shut.
pub const PROFILE_PICTURES_PRODUCTION_ENABLED: bool = true;

const _: () = assert!(ATTACHMENTS_PRODUCTION_ENABLED || !PROFILE_PICTURES_PRODUCTION_ENABLED);

/// The profile pictures gate's debug lab switch: "0" closes it (and
/// `RAVEN_LAB_ATTACHMENTS=0` closes it with attachments).
pub const LAB_PROFILE_PICTURES: &str = "RAVEN_LAB_PROFILE_PICTURES";

/// The refusal every profile picture entry point gives while the gate is
/// closed: since the 2026-11-28 switch-on only a debug build closes it (its
/// lab switches, or a security notice while advisories are on there).
pub const PROFILE_PICTURES_HOLD: &str = "PROFILE_PICTURES_HOLD: profile pictures are closed in \
    this process (a debug build with RAVEN_LAB_PROFILE_PICTURES=0 or RAVEN_LAB_ATTACHMENTS=0, or \
    a security notice in a debug build with advisories on); release builds have them on \
    (PROFILE_PICTURES_PRODUCTION_ENABLED=true), and nothing remote can close them there while \
    advisories are off";

thread_local! {
    static PICTURES_LAB: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Profile pictures are live: attachments are ([`attachments_live`]), and
/// the const (a release build follows it alone), or in a debug build this
/// thread's override, else the const unless `RAVEN_LAB_PROFILE_PICTURES=0`
/// closes it; unless a security notice holds `feature/profile-pictures`,
/// which only a build with advisories on reads (a release build has them
/// off).
pub fn pictures_live() -> bool {
    let over = if cfg!(debug_assertions) {
        PICTURES_LAB.with(std::cell::Cell::get)
    } else {
        None
    };
    attachments_live()
        && over.unwrap_or_else(|| {
            crate::pair_init::lab_gate(PROFILE_PICTURES_PRODUCTION_ENABLED, LAB_PROFILE_PICTURES)
        })
        && crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_PROFILE_PICTURES)
}

/// In-process tests switch profile pictures on or off for the current
/// thread only; `None` goes back to the const and the environment. Ignored
/// in release builds.
#[doc(hidden)]
pub fn set_lab_pictures_for_this_thread(on: Option<bool>) {
    PICTURES_LAB.with(|c| c.set(on));
}

/// This thread's override ([`set_lab_pictures_for_this_thread`]), for a
/// test that hands work to another thread.
#[doc(hidden)]
pub fn lab_pictures_for_this_thread() -> Option<bool> {
    PICTURES_LAB.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachments_production_flag_is_on() {
        const {
            assert!(ATTACHMENTS_PRODUCTION_ENABLED);
        }
    }

    #[test]
    fn hold_names_the_flag_and_the_close_switch() {
        assert!(ATTACHMENTS_HOLD.starts_with("ATTACHMENTS_HOLD:"));
        assert!(ATTACHMENTS_HOLD.contains("ATTACHMENTS_PRODUCTION_ENABLED=true"));
        assert!(ATTACHMENTS_HOLD.contains("RAVEN_LAB_ATTACHMENTS=0"));
        assert!(!ATTACHMENTS_HOLD.contains("lab-only"));
    }

    /// A gate that is on in release builds, in both builds: a release build
    /// follows the const and the hold and reads no switch ("0" does not
    /// close it there, nor does this thread's switch; CI's "every switch
    /// set" step sets the variable to "1"); a debug build follows this
    /// thread's switch first (shut, the gate is shut, whatever the const),
    /// then exactly its environment (the switch set to "0" closes it, the
    /// Lab Test A unlock changes nothing), and changes none of it (the
    /// other tests share it).
    #[test]
    fn attachments_close_switch_is_inert_in_release_builds() {
        let on = || crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_ATTACHMENTS);
        let pinned = ATTACHMENTS_PRODUCTION_ENABLED && on();
        set_lab_attachments_for_this_thread(Some(false));
        let shut_here = attachments_live();
        set_lab_attachments_for_this_thread(Some(true));
        let open_here = attachments_live();
        set_lab_attachments_for_this_thread(None);
        if !cfg!(debug_assertions) {
            // Edition 2021: a plain call. No release test needs it unset.
            std::env::set_var(LAB_ATTACHMENTS, "0");
            assert_eq!(
                attachments_live(),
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
        assert_eq!(open_here, on(), "this thread's switch did not open it");
        let set = std::env::var(LAB_ATTACHMENTS).ok();
        let want = crate::pair_init::lab_gate_value(
            true,
            ATTACHMENTS_PRODUCTION_ENABLED,
            crate::pair_init::lab_test_a_enabled(),
            set.as_deref(),
        ) && on();
        assert_eq!(attachments_live(), want);
        assert!(!crate::pair_init::lab_gate_value(
            true,
            ATTACHMENTS_PRODUCTION_ENABLED,
            true,
            Some("0")
        ));
    }

    #[test]
    fn profile_pictures_production_flag_is_on() {
        const {
            assert!(PROFILE_PICTURES_PRODUCTION_ENABLED);
        }
    }

    #[test]
    fn the_pictures_hold_names_the_flag_and_the_close_switches() {
        assert!(PROFILE_PICTURES_HOLD.starts_with("PROFILE_PICTURES_HOLD:"));
        assert!(PROFILE_PICTURES_HOLD.contains("PROFILE_PICTURES_PRODUCTION_ENABLED=true"));
        assert!(PROFILE_PICTURES_HOLD.contains("RAVEN_LAB_PROFILE_PICTURES=0"));
        assert!(PROFILE_PICTURES_HOLD.contains("RAVEN_LAB_ATTACHMENTS=0"));
        assert!(!PROFILE_PICTURES_HOLD.contains("lab-only"));
    }

    /// Runs in both builds, as
    /// [`attachments_close_switch_is_inert_in_release_builds`] does: a
    /// release build reads neither switch ("0" closes nothing there, nor
    /// does this thread's switch); a debug build's thread switch shut
    /// closes it.
    #[test]
    fn profile_pictures_close_switch_is_inert_in_release_builds() {
        let on = || {
            crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_ATTACHMENTS)
                && crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_PROFILE_PICTURES)
        };
        let pinned = ATTACHMENTS_PRODUCTION_ENABLED && PROFILE_PICTURES_PRODUCTION_ENABLED && on();
        set_lab_attachments_for_this_thread(Some(true));
        set_lab_pictures_for_this_thread(Some(false));
        let shut_here = pictures_live();
        set_lab_pictures_for_this_thread(Some(true));
        let open_here = pictures_live();
        set_lab_pictures_for_this_thread(None);
        set_lab_attachments_for_this_thread(None);
        if !cfg!(debug_assertions) {
            // Edition 2021: plain calls. No release test needs them unset.
            std::env::set_var(LAB_ATTACHMENTS, "0");
            std::env::set_var(LAB_PROFILE_PICTURES, "0");
            assert_eq!(
                pictures_live(),
                pinned,
                "the switches closed the gate in a release build"
            );
            assert_eq!(
                (shut_here, open_here),
                (pinned, pinned),
                "this thread's switch moved the gate in a release build"
            );
            return;
        }
        assert!(!shut_here, "this thread's switch did not close the gate");
        assert_eq!(open_here, on(), "this thread's switch did not open it");
        let set = std::env::var(LAB_PROFILE_PICTURES).ok();
        let want = attachments_live()
            && crate::pair_init::lab_gate_value(
                true,
                PROFILE_PICTURES_PRODUCTION_ENABLED,
                crate::pair_init::lab_test_a_enabled(),
                set.as_deref(),
            )
            && crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_PROFILE_PICTURES);
        assert_eq!(pictures_live(), want);
        assert!(!crate::pair_init::lab_gate_value(
            true,
            PROFILE_PICTURES_PRODUCTION_ENABLED,
            true,
            Some("0")
        ));
    }

    /// A release build takes, keeps, fetches, serves and makes photos and
    /// profile pictures only; a debug build every kind. The thread's
    /// release kinds give a debug test the release answer.
    #[test]
    fn a_release_build_has_photos_and_profile_pictures_only() {
        use crate::attachment::offer::Kind;
        let all = [Kind::Photo, Kind::Voice, Kind::File, Kind::Profile];
        let release: Vec<Kind> = all
            .into_iter()
            .filter(|k| kind_live_in(false, *k))
            .collect();
        assert_eq!(release, [Kind::Photo, Kind::Profile]);
        assert!(all.into_iter().all(|k| kind_live_in(true, k)));
        assert_eq!(
            all.map(kind_live),
            all.map(|k| kind_live_in(cfg!(debug_assertions), k))
        );
        set_release_kinds_for_this_thread(true);
        let as_release = all.map(kind_live);
        set_release_kinds_for_this_thread(false);
        assert_eq!(as_release, all.map(|k| kind_live_in(false, k)));
    }

    /// A picture travels as an attachment: with attachments off for this
    /// thread no switch of its own opens the pictures gate.
    #[test]
    fn pictures_are_never_live_while_attachments_are_not() {
        if !cfg!(debug_assertions) {
            return;
        }
        set_lab_attachments_for_this_thread(Some(false));
        set_lab_pictures_for_this_thread(Some(true));
        let live = pictures_live();
        set_lab_attachments_for_this_thread(Some(true));
        let both = pictures_live();
        set_lab_pictures_for_this_thread(Some(false));
        let off = pictures_live();
        set_lab_attachments_for_this_thread(None);
        set_lab_pictures_for_this_thread(None);
        assert!(!live);
        assert_eq!(
            both,
            crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_PROFILE_PICTURES)
                && crate::suite_policy::hold_allows(crate::suite_registry::FEATURE_ATTACHMENTS)
        );
        assert!(!off);
    }
}

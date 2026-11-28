//! Keep watch (iOS): what an engine and a node need of a profile's move
//! without being part of it (`crate::profile_move`, which is iOS's alone):
//! the mark a move leaves in a profile's old place, and the move's lock as
//! an engine's call holds it on a profile in an app group's folder.
//!
//! Compiled on every Unix so that the programs' own wiring of it is tested
//! on a desktop; off iOS nothing calls it outside tests (a profile is in an
//! app group's folder on iOS only, `paths::ios_app_group_root`).

use std::path::Path;
use std::time::{Duration, Instant};

/// The move's lock, in the root of the app group's folder: every step of a
/// move holds it alone, every call of an engine on a profile in the group's
/// folder holds it shared ([`in_use_under`]).
pub const MOVE_LOCK: &str = ".raven-profile-move.lock";

/// What a move leaves in the old place once the profile left it: a file, so
/// that no folder can be made there. Its bytes never change (a mark of an
/// older build must still be known for one: `the_mark_is_what_it_was`).
pub const LEFT_HERE: &[u8] = b"Raven: this profile moved into the app group's folder.\n";

/// Whether the regular file at `path` is the mark a move leaves
/// ([`LEFT_HERE`]). A folder, a link or nothing there is none.
pub fn left_here(path: &Path) -> std::io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.is_file() || meta.len() != LEFT_HERE.len() as u64 {
        return Ok(false);
    }
    Ok(std::fs::read(path)? == LEFT_HERE)
}

/// Whether a regular file of the mark's length lies at `path`: what
/// [`old_place_left`] takes for the mark when it cannot be read (an iPhone
/// not unlocked since its restart reads no file of the app's).
fn mark_sized(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() == LEFT_HERE.len() as u64)
}

/// Whether the profile that was at `data_dir` left it in a move: its kept
/// folder lies beside it (`<name>.kept`), or the move's mark lies in its
/// place (a file of the mark's length that cannot be read counts for it),
/// or the copy of a way back lies beside it (`<name>.moving`: where the
/// way back's last step is two steps, the place is empty for a moment).
/// Nothing opens such a place (it would start a new profile under the
/// moved one's keychain names).
pub fn old_place_left(data_dir: &Path) -> bool {
    let beside = |end: &str| {
        data_dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(|name| data_dir.with_file_name(format!("{name}{end}")))
            .is_some_and(|path| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()))
    };
    beside(".kept")
        || beside(".moving")
        || left_here(data_dir).unwrap_or_else(|_| mark_sized(data_dir))
}

/// The move's lock held, shared, while an engine's call runs on a profile
/// in an app group's folder ([`in_use_under`]).
pub struct InUse(#[allow(dead_code)] std::fs::File);

/// Why a call does not run now ([`in_use_under`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotNow {
    /// A step of a move holds the profile.
    Moving,
    /// The profile's folder is not there (the profile went back, or never
    /// came): the call would make the folder anew.
    NotThere,
    /// The lock may not be opened now (an iPhone not unlocked since its
    /// restart opens no file of the group's folder).
    NotReadable,
    /// The lock could not be opened or taken.
    Lock,
}

impl NotNow {
    /// In words that name no folder.
    pub fn words(self) -> &'static str {
        match self {
            NotNow::Moving => "this profile is being moved right now",
            NotNow::NotThere => "this profile is not in the app group's folder",
            NotNow::NotReadable => "this profile cannot be read right now",
            NotNow::Lock => "the lock of this profile's move could not be taken",
        }
    }
}

/// How long an engine's call waits for a step of a move to end (a step
/// holds the lock for a moment; a finish lets go of it before it erases).
pub const CALL_WAIT: Duration = Duration::from_secs(1);

/// The lock file at `path`, made 0600 when missing, not yet locked.
pub fn open_lock(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// An engine's call begins on the profile at `data_dir`, which lies in the
/// app group's folder `root`: it holds the move's lock, shared, until what
/// this returns is dropped, and the profile's folder is there, so that no
/// step of a move renames it meanwhile. A step that holds the lock is
/// waited for up to `wait` (a step holds it for a moment).
pub fn in_use_under(root: &Path, data_dir: &Path, wait: Duration) -> Result<InUse, NotNow> {
    use std::os::fd::AsRawFd;
    let file = open_lock(&root.join(MOVE_LOCK)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            NotNow::NotReadable
        } else {
            NotNow::Lock
        }
    })?;
    let until = Instant::now() + wait;
    // SAFETY: a file descriptor this function owns.
    while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock {
            return Err(NotNow::Lock);
        }
        if Instant::now() >= until {
            return Err(NotNow::Moving);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !std::fs::symlink_metadata(data_dir).is_ok_and(|m| m.is_dir()) {
        return Err(NotNow::NotThere);
    }
    Ok(InUse(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mark of any build is known by every later one: its bytes are fixed.
    #[test]
    fn the_mark_is_what_it_was() {
        assert_eq!(
            LEFT_HERE,
            b"Raven: this profile moved into the app group's folder.\n"
        );
        assert_eq!(MOVE_LOCK, ".raven-profile-move.lock");
    }

    /// The old place counts as left with the kept folder beside it (the mark
    /// not yet there), with the mark alone (after a finish), and not for a
    /// file named as the kept folder, half a mark, or a folder.
    #[test]
    fn an_old_place_is_left_by_the_kept_folder_or_the_mark() {
        let dir = tempfile::tempdir().unwrap();
        let place = dir.path().join("Raven");
        let kept = dir.path().join("Raven.kept");
        assert!(!old_place_left(&place));
        std::fs::create_dir(&place).unwrap();
        assert!(!old_place_left(&place) && !left_here(&place).unwrap());
        std::fs::write(&kept, b"a file").unwrap();
        assert!(!old_place_left(&place));
        std::fs::remove_file(&kept).unwrap();
        std::fs::create_dir(&kept).unwrap();
        assert!(old_place_left(&place));
        std::fs::remove_dir(&kept).unwrap();
        // A way back's copy beside the place closes it too, as a folder
        // only, and whether the place is empty or not.
        let moving = dir.path().join("Raven.moving");
        std::fs::write(&moving, LEFT_HERE).unwrap();
        assert!(!old_place_left(&place));
        std::fs::remove_file(&moving).unwrap();
        std::fs::create_dir(&moving).unwrap();
        assert!(old_place_left(&place));
        std::fs::remove_dir(&place).unwrap();
        assert!(old_place_left(&place));
        std::fs::remove_dir(&moving).unwrap();
        assert!(!old_place_left(&place));
        std::fs::write(&place, &LEFT_HERE[..LEFT_HERE.len() - 1]).unwrap();
        assert!(!old_place_left(&place));
        std::fs::write(&place, LEFT_HERE).unwrap();
        assert!(old_place_left(&place) && left_here(&place).unwrap());
        // A mark that cannot be read still says the place was left.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(left_here(&place).is_err() && old_place_left(&place));
            std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // A link to a mark is none.
        let link = dir.path().join("Link");
        std::os::unix::fs::symlink(&place, &link).unwrap();
        assert!(!left_here(&link).unwrap() && !old_place_left(&link));
    }

    /// A call waits a moment for a step to end, runs only where the
    /// profile's folder is (a file or a link there is none), and makes
    /// nothing.
    #[test]
    fn a_call_holds_the_lock_shared_where_the_profiles_folder_is() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let profile = root.join("Library/Raven");
        let short = Duration::from_millis(100);
        assert_eq!(
            in_use_under(root, &profile, short).err(),
            Some(NotNow::NotThere)
        );
        assert!(!profile.exists() && !root.join("Library").exists());
        std::fs::create_dir_all(root.join("Library")).unwrap();
        std::fs::write(&profile, b"x").unwrap();
        assert_eq!(
            in_use_under(root, &profile, short).err(),
            Some(NotNow::NotThere)
        );
        std::fs::remove_file(&profile).unwrap();
        std::os::unix::fs::symlink(root, &profile).unwrap();
        assert_eq!(
            in_use_under(root, &profile, short).err(),
            Some(NotNow::NotThere)
        );
        std::fs::remove_file(&profile).unwrap();
        std::fs::create_dir(&profile).unwrap();
        let (one, two) = (
            in_use_under(root, &profile, short).unwrap(),
            in_use_under(root, &profile, short).unwrap(),
        );
        // Under them a step's lock is not to be had; after them it is.
        let step = open_lock(&root.join(MOVE_LOCK)).unwrap();
        let alone = |f: &std::fs::File| {
            // SAFETY: a file descriptor this test owns.
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
        };
        assert!(!alone(&step));
        drop((one, two));
        assert!(alone(&step));
        // While a step holds it no call begins; one that ends within the
        // wait lets the call run.
        assert_eq!(
            in_use_under(root, &profile, short).err(),
            Some(NotNow::Moving)
        );
        let ends = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(step);
        });
        assert!(in_use_under(root, &profile, Duration::from_secs(5)).is_ok());
        ends.join().unwrap();
        // A lock that may not be opened (as before an iPhone's first unlock)
        // is "not now", under its own word; one that cannot be made is not.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let lock = root.join(MOVE_LOCK);
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                in_use_under(root, &profile, short).err(),
                Some(NotNow::NotReadable)
            );
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let nowhere = root.join("no-such-folder");
        assert_eq!(
            in_use_under(&nowhere, &profile, short).err(),
            Some(NotNow::Lock)
        );
        for words in [
            NotNow::Moving,
            NotNow::NotThere,
            NotNow::NotReadable,
            NotNow::Lock,
        ]
        .map(NotNow::words)
        {
            assert!(!words.contains('/') && !words.contains(root.to_str().unwrap()));
        }
    }
}

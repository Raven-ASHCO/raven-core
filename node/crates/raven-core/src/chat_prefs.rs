//! The chat controls kept on this device (0.1.1, the owner's chat
//! controls): which chats are pinned to the top of the chat list, and which
//! were deleted from it (`raven chats delete`, the apps' "Delete chat"),
//! hidden until a new message arrives. Every UI on this device reads the same
//! file: the CLI, the terminal app and the desktop and phone apps
//! (raven-client's `chats.*` ops). Nothing of it is ever sent: the other
//! person is never told.
//!
//! It also keeps each friend's look: one small number an app gives a friend
//! who has no picture, naming which of the app's own drawings stands for
//! them ([`set_looks`]). The number means nothing here: it is kept so that
//! the drawing stays the same when other friends come and go, and it leaves
//! with the contact ([`forget`]; what a removal could not forget goes at the
//! next [`set_looks`], or when that contact is saved anew, [`forget_look`];
//! both forgets are best effort for their callers). Like the rest it is
//! never sent.
//!
//! [`CHAT_PREFS_FILE`] holds `{"pinned": [chat, ...], "hidden": [{"chat":
//! chat, "at_ms": ms}, ...], "looks": {chat: number, ...}}`, a chat being
//! [`contact_chat`] or [`group_chat`] (`looks` has friends only, and is left
//! out while none is kept). It names friends' keys and groups, so it is
//! sealed (RMS1 kind 129) in a sealed profile; a plain profile keeps plain
//! JSON, and the migration seals it with the rest. A file with nothing in it
//! is removed.
//!
//! A build from before the looks reads a file that has them (it ignores the
//! part) and writes the file without them at its next write of it (a pin, an
//! unpin, a deleted chat, a removed contact whose chat was pinned or
//! deleted): the looks are gone then, and the app gives them anew. A friend
//! such a build removes while it has nothing else to write keeps their look
//! in the file, which is why [`set_looks`] drops the looks of chats that are
//! no saved friend's. The other
//! way round, a `looks` part this build cannot read (a later build's, in
//! another shape) counts as no looks and not as a file that cannot be
//! read: the pins and the deleted chats load and can be changed, and this
//! build's next write of the file leaves that part out.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::at_rest::{self, AtRestError, Kind};

/// The chat controls' file in the data dir.
pub const CHAT_PREFS_FILE: &str = "chat_prefs.json";

/// Its writer lock (`at_rest::FILES`).
pub const CHAT_PREFS_LOCK: &str = ".at_rest.chat_prefs.lock.sqlite";

/// At most this many pinned chats and as many hidden ones are kept (the
/// oldest go first): a contact book holds far fewer friends and groups. At
/// most this many looks too, and there none is dropped to make room: once
/// this many are kept a further friend's is not kept ([`set_looks`] says so
/// in its answer).
pub const MAX_CHATS: usize = 1024;

/// The chats with friends start with this ([`contact_chat`]).
const CONTACT_PREFIX: &str = "contact:";

/// How long [`forget_look`] waits for the file's writer lock while another
/// program holds it: long enough for that program's one write to end, and
/// short for a person who is adding a friend. (The other writers wait the
/// 10 s of [`at_rest::lock_file`].)
const FORGET_LOOK_WAIT: Duration = Duration::from_secs(1);

/// One chat deleted from the list at `at_ms` (Raven's clock): hidden while
/// no message newer than that arrived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenChat {
    pub chat: String,
    pub at_ms: u64,
}

/// What [`CHAT_PREFS_FILE`] holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatPrefs {
    /// Pinned chats, the newest pin first.
    #[serde(default)]
    pub pinned: Vec<String>,
    #[serde(default)]
    pub hidden: Vec<HiddenChat>,
    /// Each friend's look, by their chat ([`contact_chat`]): a number an
    /// app chose, which Raven only keeps. Left out of the file while empty,
    /// so a file without looks is byte for byte what it was before them.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "read_looks"
    )]
    pub looks: BTreeMap<String, u16>,
}

/// The `looks` part as it is kept. A part that is no object (a later
/// build's, in another shape) counts as no looks; an entry that is no
/// friend's chat, or whose number is not a whole number 0..=65535 (another
/// build's, a hand edit), counts as none. Either is gone at this build's
/// next write of the file, and neither makes the pins unreadable. (What
/// fails the whole file is what fails any part of it: a `looks` given twice,
/// or nested deeper than serde_json reads. No build writes either.)
fn read_looks<'de, D>(from: D) -> Result<BTreeMap<String, u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let serde_json::Value::Object(entries) = serde_json::Value::deserialize(from)? else {
        return Ok(BTreeMap::new());
    };
    Ok(entries
        .into_iter()
        .filter_map(|(chat, number)| {
            let look = u16::try_from(number.as_u64()?).ok()?;
            is_contact_chat(&chat).then_some((chat, look))
        })
        .collect())
}

/// The chat with one friend: their key, lowercase hex.
pub fn contact_chat(pub_hex: &str) -> String {
    format!("{CONTACT_PREFIX}{}", pub_hex.trim().to_ascii_lowercase())
}

fn is_contact_chat(chat: &str) -> bool {
    chat.starts_with(CONTACT_PREFIX)
}

/// A group chat: its id, lowercase hex.
pub fn group_chat(id_hex: &str) -> String {
    format!("group:{}", id_hex.trim().to_ascii_lowercase())
}

impl ChatPrefs {
    pub fn is_pinned(&self, chat: &str) -> bool {
        self.pinned.iter().any(|p| p == chat)
    }

    /// Deleted from the chat list and no message came since: `newest_ms` is
    /// the newest message of that chat (0 without one).
    pub fn is_hidden(&self, chat: &str, newest_ms: u64) -> bool {
        self.hidden
            .iter()
            .any(|h| h.chat == chat && newest_ms <= h.at_ms)
    }

    fn set_pinned(&mut self, chat: &str, pinned: bool) {
        self.pinned.retain(|p| p != chat);
        if pinned {
            self.pinned.insert(0, chat.to_owned());
            self.pinned.truncate(MAX_CHATS);
        }
    }

    fn hide(&mut self, chat: &str, at_ms: u64) {
        self.hidden.retain(|h| h.chat != chat);
        self.hidden.insert(
            0,
            HiddenChat {
                chat: chat.to_owned(),
                at_ms,
            },
        );
        self.hidden.truncate(MAX_CHATS);
    }

    /// The look kept for the chat with a friend, when one is.
    pub fn look(&self, chat: &str) -> Option<u16> {
        self.looks.get(chat).copied()
    }

    /// Keeps `look` for the chat with a friend, or forgets it (`None`).
    /// With `if_none` a look already kept stays. A new one is not kept once
    /// [`MAX_CHATS`] are.
    fn set_look(&mut self, chat: &str, look: Option<u16>, if_none: bool) {
        let Some(look) = look else {
            self.looks.remove(chat);
            return;
        };
        let full = self.looks.len() >= MAX_CHATS;
        match self.looks.get_mut(chat) {
            Some(_) if if_none => {}
            Some(kept) => *kept = look,
            None if full => {}
            None => {
                self.looks.insert(chat.to_owned(), look);
            }
        }
    }

    fn forget(&mut self, chat: &str) {
        self.pinned.retain(|p| p != chat);
        self.hidden.retain(|h| h.chat != chat);
        self.looks.remove(chat);
    }

    fn is_empty(&self) -> bool {
        self.pinned.is_empty() && self.hidden.is_empty() && self.looks.is_empty()
    }
}

fn prefs_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CHAT_PREFS_FILE)
}

/// The writes of the file by this process, counted for the tests (they
/// hold that one call is one write). In the tests and in a debug build
/// only: a release build has no counter, and [`note_write`] is empty there.
#[cfg(any(test, debug_assertions))]
mod write_count {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    /// How often this process changed the file of each data dir.
    static WRITES: Mutex<BTreeMap<PathBuf, u64>> = Mutex::new(BTreeMap::new());

    /// One name for a data dir, however it was reached (a link on the way).
    fn key(data_dir: &Path) -> PathBuf {
        std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf())
    }

    pub(super) fn note(data_dir: &Path) {
        let mut writes = WRITES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = writes.entry(key(data_dir)).or_default();
        *count = count.saturating_add(1);
    }

    pub(super) fn of(data_dir: &Path) -> u64 {
        WRITES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&key(data_dir))
            .copied()
            .unwrap_or(0)
    }
}

/// The file of `data_dir` was written, or removed, just now.
#[cfg(any(test, debug_assertions))]
fn note_write(data_dir: &Path) {
    write_count::note(data_dir);
}

#[cfg(not(any(test, debug_assertions)))]
fn note_write(_data_dir: &Path) {}

/// How many times this process wrote [`CHAT_PREFS_FILE`] of `data_dir` (a
/// removal once nothing was left counts as one). A count, nothing of the
/// file: the tests read it to hold that one call is one write. In the
/// tests and in a debug build only; a release build does not have it.
#[cfg(any(test, debug_assertions))]
pub fn writes(data_dir: &Path) -> u64 {
    write_count::of(data_dir)
}

/// The saved chat controls; nothing pinned or hidden without a file. An
/// error when it cannot be read now: one that [`AtRestError::is_unavailable`]
/// says may work later (the at-rest key of a sealed profile not loaded yet),
/// or one that will not (a changed byte, another profile's file, bad JSON).
pub fn load(data_dir: &Path) -> Result<ChatPrefs, AtRestError> {
    Ok(
        at_rest::load_json::<ChatPrefs>(data_dir, &prefs_path(data_dir), Kind::ChatPrefs)?
            .unwrap_or_default(),
    )
}

/// Read, change and write the file under its writer lock: RMS1 in a sealed
/// profile (refused, `KeyUnavailable`, while the key is not loaded: never
/// plaintext there), plain JSON otherwise; removed once nothing is left in
/// it. A file that cannot be read is never written over. Refused
/// (`NoIdentity`) on a profile without an identity, where a file would make
/// the first `raven init` refuse the profile.
fn edit(data_dir: &Path, change: impl FnOnce(&mut ChatPrefs)) -> Result<(), AtRestError> {
    edit_within(data_dir, None, change)
}

/// [`edit`]; `wait`: how long to wait for the writer lock while another
/// holds it (`None`: the usual 10 s).
fn edit_within(
    data_dir: &Path,
    wait: Option<Duration>,
    change: impl FnOnce(&mut ChatPrefs),
) -> Result<(), AtRestError> {
    if !crate::identity_store::identity_recorded(data_dir)
        .map_err(|e| AtRestError::Io(e.to_string()))?
    {
        return Err(AtRestError::NoIdentity);
    }
    let path = prefs_path(data_dir);
    let lock = match wait {
        Some(wait) => at_rest::lock_file_within(data_dir, &path, Kind::ChatPrefs, wait)?,
        None => at_rest::lock_file(data_dir, &path, Kind::ChatPrefs)?,
    };
    let mut prefs = lock.load_json::<ChatPrefs>()?.unwrap_or_default();
    let before = prefs.clone();
    change(&mut prefs);
    if prefs == before {
        return Ok(());
    }
    if prefs.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => {
                crate::paths::sync_dir_best_effort(data_dir);
                note_write(data_dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(AtRestError::Io(e.to_string())),
        }
        return Ok(());
    }
    lock.store_json(&prefs)?;
    note_write(data_dir);
    Ok(())
}

/// Pin `chat` to the top of the chat list, or unpin it. `pinned` as asked.
pub fn set_pinned(data_dir: &Path, chat: &str, pinned: bool) -> Result<bool, AtRestError> {
    edit(data_dir, |p| p.set_pinned(chat, pinned))?;
    Ok(pinned)
}

/// Leave `chat` out of the chat list until a message newer than `at_ms`
/// arrives (Delete chat).
pub fn hide(data_dir: &Path, chat: &str, at_ms: u64) -> Result<(), AtRestError> {
    edit(data_dir, |p| p.hide(chat, at_ms))
}

/// Keep, change or forget friends' looks, all of them in one read, change
/// and write of the file under its writer lock (one sealed write, however
/// many friends). Each entry names the chat with a friend ([`contact_chat`])
/// and the look to keep for it (0..=65535, a number the app chose and Raven
/// does not read), or `None` to forget it. With `if_none` a friend who
/// already has a look keeps it (two apps on one profile: the first one's
/// stays); a `None` forgets whatever `if_none` says. An entry that names no
/// friend's chat (a group) is left out. The same chat twice: in the order
/// given.
///
/// The answer has, for each entry in the order given, the look now kept for
/// that chat: the one asked for, the one that was there first (`if_none`),
/// or `None` (forgotten, a group, no saved friend's, or not kept because
/// [`MAX_CHATS`] looks are kept already). Errors as [`set_pinned`]'s;
/// nothing is written then.
///
/// `friends` is asked once, under the file's lock, for the chats of every
/// saved friend as the friends list is at that moment (`None`: the caller
/// cannot say). With a list, every look kept for a chat that is not in it
/// is dropped in the same write, before the entries are looked at, and an
/// entry that names such a chat is left out. So what the removal of a
/// friend could not forget (the file could not be written then, or a build
/// from before looks removed them) does not stay in the file and does not
/// count toward [`MAX_CHATS`]. Without a list nothing is dropped. Pins and
/// deleted chats are not touched either way.
pub fn set_looks(
    data_dir: &Path,
    changes: &[(String, Option<u16>)],
    if_none: bool,
    friends: impl FnOnce() -> Option<HashSet<String>>,
) -> Result<Vec<Option<u16>>, AtRestError> {
    let mut kept = Vec::new();
    edit(data_dir, |p| {
        let friends = friends();
        if let Some(friends) = &friends {
            p.looks.retain(|chat, _| friends.contains(chat));
        }
        let saved = |chat: &str| friends.as_ref().is_none_or(|f| f.contains(chat));
        for (chat, look) in changes {
            if is_contact_chat(chat) && saved(chat) {
                p.set_look(chat, *look, if_none);
            }
        }
        kept = changes.iter().map(|(chat, _)| p.look(chat)).collect();
    })?;
    Ok(kept)
}

/// Forget the look kept for `chat` and nothing else of it: `true` when one
/// was kept. For a contact saved anew, before its row is saved: a look left
/// from an earlier time this key was a contact is not kept for the new one.
/// Nothing is locked or written while none is kept (no file, or no look for
/// this chat in it), and a file that cannot be read now, which shows no
/// look to anyone, is left as it is (`false`). An error only when a look is
/// there and cannot be removed; the caller saves its contact all the same.
/// It never holds an add up for long: where a look is there and another
/// program holds the file's lock it waits [`FORGET_LOOK_WAIT`] at the most.
pub fn forget_look(data_dir: &Path, chat: &str) -> Result<bool, AtRestError> {
    if !load(data_dir).is_ok_and(|prefs| prefs.look(chat).is_some()) {
        return Ok(false);
    }
    let mut had = false;
    edit_within(data_dir, Some(FORGET_LOOK_WAIT), |p| {
        had = p.looks.remove(chat).is_some();
    })?;
    Ok(had)
}

/// Forget everything kept for `chat`: its pin, its deletion and its look.
/// Called when a contact is removed (nothing calls it for a group: a group's
/// pin and deleted mark stay after it is left). Nothing is made when there
/// is no file.
pub fn forget(data_dir: &Path, chat: &str) -> Result<(), AtRestError> {
    if std::fs::symlink_metadata(prefs_path(data_dir))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(());
    }
    edit(data_dir, |p| p.forget(chat))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contact_book::tests::{profile, seal};

    const T: u64 = 1_800_000_000_000;
    const BOB: &str = "AA11";

    /// [`super::set_looks`] by a caller that cannot say who the friends
    /// are: nothing is dropped.
    fn set_looks(
        data_dir: &Path,
        changes: &[(String, Option<u16>)],
        if_none: bool,
    ) -> Result<Vec<Option<u16>>, AtRestError> {
        super::set_looks(data_dir, changes, if_none, || None)
    }

    /// [`super::set_looks`] by a caller whose saved friends are `friends`.
    fn set_looks_among(
        data_dir: &Path,
        changes: &[(String, Option<u16>)],
        if_none: bool,
        friends: &[&String],
    ) -> Result<Vec<Option<u16>>, AtRestError> {
        let friends: HashSet<String> = friends.iter().map(|chat| (*chat).clone()).collect();
        super::set_looks(data_dir, changes, if_none, || Some(friends))
    }

    /// Pinned and hidden chats round-trip; a chat is hidden only until a
    /// message newer than its deletion; a newer pin goes first; a file with
    /// nothing left in it is removed, and a profile without an identity gets
    /// nothing at all.
    #[test]
    fn pins_and_hidden_chats_round_trip_and_an_empty_file_goes() {
        let bare = tempfile::tempdir().unwrap();
        assert!(matches!(
            set_pinned(bare.path(), "contact:aa", true),
            Err(AtRestError::NoIdentity)
        ));
        assert_eq!(std::fs::read_dir(bare.path()).unwrap().count(), 0);
        forget(bare.path(), "contact:aa").unwrap();
        assert_eq!(std::fs::read_dir(bare.path()).unwrap().count(), 0);

        let dir = profile();
        let dd = dir.path();
        assert_eq!(load(dd).unwrap(), ChatPrefs::default());
        let bob = contact_chat(BOB);
        assert_eq!(bob, "contact:aa11");
        let club = group_chat("BEEF");
        assert!(set_pinned(dd, &bob, true).unwrap());
        set_pinned(dd, &club, true).unwrap();
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.pinned, vec![club.clone(), bob.clone()]);
        assert!(prefs.is_pinned(&bob) && !prefs.is_hidden(&bob, 0));

        hide(dd, &bob, T).unwrap();
        let prefs = load(dd).unwrap();
        assert!(prefs.is_hidden(&bob, 0));
        assert!(prefs.is_hidden(&bob, T), "nothing newer came");
        assert!(
            !prefs.is_hidden(&bob, T + 1),
            "a new message shows it again"
        );
        assert!(!prefs.is_hidden(&club, 0));
        hide(dd, &bob, T + 10).unwrap();
        assert_eq!(load(dd).unwrap().hidden.len(), 1, "one entry per chat");

        set_pinned(dd, &club, false).unwrap();
        forget(dd, &bob).unwrap();
        assert!(!dd.join(CHAT_PREFS_FILE).exists(), "nothing left: removed");
        assert_eq!(load(dd).unwrap(), ChatPrefs::default());
    }

    /// Privacy: in a sealed profile the file is RMS1 (kind 129) and names no
    /// key; it reads back with the key, says "not now" without it, and the
    /// migration seals a plain one.
    #[test]
    fn chat_prefs_are_sealed_in_a_sealed_profile() {
        let dir = profile();
        let dd = dir.path();
        let key = "ab".repeat(32);
        set_pinned(dd, &contact_chat(&key), true).unwrap();
        assert!(!at_rest::is_sealed(
            &std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap()
        ));
        seal(dd);
        let bytes = std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap();
        assert!(at_rest::is_sealed_as(Kind::ChatPrefs, &bytes), "migrated");
        assert_eq!(bytes[5], 129, "kind 129");
        assert!(!bytes.windows(key.len()).any(|w| w == key.as_bytes()));
        assert!(load(dd).unwrap().is_pinned(&contact_chat(&key)));
        hide(dd, &contact_chat(&key), T).unwrap();
        let bytes = std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap();
        assert!(at_rest::is_sealed_as(Kind::ChatPrefs, &bytes));

        at_rest::forget_cached_keys(dd);
        let waiting = load(dd).unwrap_err();
        assert!(waiting.is_unavailable(), "{waiting}");
        assert!(matches!(
            set_pinned(dd, "contact:cd", true),
            Err(AtRestError::KeyUnavailable(_))
        ));
        assert_eq!(std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap(), bytes);
    }

    fn friend(n: u8) -> String {
        contact_chat(&hex::encode([n; 32]))
    }

    fn give(chats: &[(&String, u16)]) -> Vec<(String, Option<u16>)> {
        chats
            .iter()
            .map(|(chat, look)| ((*chat).clone(), Some(*look)))
            .collect()
    }

    /// Looks are kept, changed and forgotten; with `if_none` the one that
    /// was there first stays; a group gets none; a profile without an
    /// identity gets nothing at all.
    #[test]
    fn looks_are_kept_changed_and_forgotten() {
        let bare = tempfile::tempdir().unwrap();
        assert!(matches!(
            set_looks(bare.path(), &give(&[(&friend(1), 7)]), true),
            Err(AtRestError::NoIdentity)
        ));
        assert_eq!(std::fs::read_dir(bare.path()).unwrap().count(), 0);

        let dir = profile();
        let dd = dir.path();
        let (bob, carol, dave) = (friend(1), friend(2), friend(3));
        assert_eq!(load(dd).unwrap().look(&bob), None);

        // Two at once: both kept, the lowest and the highest number.
        let kept = set_looks(dd, &give(&[(&bob, 0), (&carol, u16::MAX)]), true).unwrap();
        assert_eq!(kept, [Some(0), Some(u16::MAX)]);
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.look(&bob), Some(0));
        assert_eq!(prefs.look(&carol), Some(u16::MAX));
        assert_eq!(prefs.look(&dave), None);
        assert!(prefs.pinned.is_empty() && prefs.hidden.is_empty());

        // if_none: Bob keeps his, Dave (who had none) gets the one asked
        // for, and the answer says what is kept now.
        let kept = set_looks(dd, &give(&[(&bob, 99), (&dave, 300)]), true).unwrap();
        assert_eq!(kept, [Some(0), Some(300)]);
        assert_eq!(load(dd).unwrap().look(&bob), Some(0));

        // Without it the new number replaces the old one.
        let kept = set_looks(dd, &give(&[(&bob, 99)]), false).unwrap();
        assert_eq!(kept, [Some(99)]);
        assert_eq!(load(dd).unwrap().look(&bob), Some(99));
        assert_eq!(load(dd).unwrap().look(&carol), Some(u16::MAX), "untouched");

        // None forgets one, whatever if_none says; the others stay.
        let kept = set_looks(dd, &[(bob.clone(), None), (carol.clone(), None)], true).unwrap();
        assert_eq!(kept, [None, None]);
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.look(&bob), None);
        assert_eq!(prefs.look(&carol), None);
        assert_eq!(prefs.look(&dave), Some(300));

        // The same friend twice in one call: in the order given.
        let twice = give(&[(&bob, 5), (&bob, 6)]);
        assert_eq!(set_looks(dd, &twice, true).unwrap(), [Some(5), Some(5)]);
        assert_eq!(set_looks(dd, &twice, false).unwrap(), [Some(6), Some(6)]);

        // Friends only: a group's chat is left out.
        let club = group_chat("BEEF");
        let kept = set_looks(dd, &give(&[(&club, 8)]), false).unwrap();
        assert_eq!(kept, [None]);
        assert!(!load(dd).unwrap().looks.contains_key(&club));
    }

    /// A removed contact leaves nothing behind: `forget` takes the look
    /// with the pin, and the file goes once nothing is left in it; a pin
    /// and an unpin beside a look leave the look alone.
    #[test]
    fn forget_takes_the_look_and_a_file_with_nothing_left_is_removed() {
        let dir = profile();
        let dd = dir.path();
        let (bob, carol) = (friend(1), friend(2));
        set_looks(dd, &give(&[(&bob, 41), (&carol, 42)]), true).unwrap();
        set_pinned(dd, &bob, true).unwrap();
        hide(dd, &bob, T).unwrap();
        set_pinned(dd, &bob, false).unwrap();
        assert_eq!(load(dd).unwrap().look(&bob), Some(41), "a pin is no look");

        forget(dd, &bob).unwrap();
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.look(&bob), None);
        assert!(!prefs.is_pinned(&bob) && !prefs.is_hidden(&bob, 0));
        assert_eq!(prefs.look(&carol), Some(42), "only the one forgotten");
        let text = std::fs::read_to_string(dd.join(CHAT_PREFS_FILE)).unwrap();
        assert!(!text.contains(&bob), "the removed friend's key is gone");

        // Only a look left, and it goes: the file goes with it.
        assert!(dd.join(CHAT_PREFS_FILE).exists());
        forget(dd, &carol).unwrap();
        assert!(!dd.join(CHAT_PREFS_FILE).exists(), "nothing left: removed");
        // The same through a look cleared.
        set_looks(dd, &give(&[(&bob, 1)]), true).unwrap();
        assert!(dd.join(CHAT_PREFS_FILE).exists());
        set_looks(dd, &[(bob.clone(), None)], false).unwrap();
        assert!(!dd.join(CHAT_PREFS_FILE).exists(), "nothing left: removed");
    }

    /// The bound: MAX_CHATS looks are kept and a further friend's is not
    /// (the answer says so); nothing kept is dropped to make room; a kept
    /// one can still be changed, and a place freed is free.
    #[test]
    fn looks_are_bounded_and_a_kept_one_never_goes() {
        let dir = profile();
        let dd = dir.path();
        let chat = |i: usize| contact_chat(&format!("{i:064x}"));
        let all: Vec<(String, Option<u16>)> = (0..MAX_CHATS + 3)
            .map(|i| (chat(i), Some(i as u16)))
            .collect();
        let kept = set_looks(dd, &all, true).unwrap();
        assert_eq!(kept.len(), MAX_CHATS + 3);
        for (i, look) in kept.iter().enumerate() {
            let want = (i < MAX_CHATS).then_some(i as u16);
            assert_eq!(*look, want, "friend {i}");
        }
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.looks.len(), MAX_CHATS);
        assert_eq!(prefs.look(&chat(0)), Some(0), "the first one stays");
        assert_eq!(prefs.look(&chat(MAX_CHATS)), None);

        // Full: a kept one changes, a new one is still not kept.
        let kept = set_looks(
            dd,
            &[(chat(0), Some(9)), (chat(MAX_CHATS + 1), Some(9))],
            false,
        )
        .unwrap();
        assert_eq!(kept, [Some(9), None]);
        assert_eq!(load(dd).unwrap().looks.len(), MAX_CHATS);

        // One forgotten: its place is free for the next.
        forget(dd, &chat(1)).unwrap();
        let kept = set_looks(dd, &[(chat(MAX_CHATS + 1), Some(77))], true).unwrap();
        assert_eq!(kept, [Some(77)]);
        assert_eq!(load(dd).unwrap().looks.len(), MAX_CHATS);
    }

    /// One call is one write of the file, however many friends it names;
    /// a call that changes nothing writes nothing; the bytes of a file
    /// without looks are what they were before looks.
    #[test]
    fn many_looks_are_one_write_and_no_change_is_none() {
        let dir = profile();
        let dd = dir.path();
        assert_eq!(writes(dd), 0);
        let fifty: Vec<(String, Option<u16>)> =
            (1..=50u8).map(|n| (friend(n), Some(n.into()))).collect();
        set_looks(dd, &fifty, true).unwrap();
        assert_eq!(writes(dd), 1, "fifty friends, one write");
        assert_eq!(load(dd).unwrap().looks.len(), 50);

        // The same again changes nothing: no write, the same file.
        let file = dd.join(CHAT_PREFS_FILE);
        let before = std::fs::read(&file).unwrap();
        let other: Vec<(String, Option<u16>)> =
            (1..=50u8).map(|n| (friend(n), Some(900))).collect();
        set_looks(dd, &other, true).unwrap();
        set_looks(dd, &fifty, false).unwrap();
        set_looks(dd, &[], false).unwrap();
        assert_eq!(writes(dd), 1);
        assert_eq!(std::fs::read(&file).unwrap(), before);

        // Each change of another kind is one more.
        set_pinned(dd, &friend(1), true).unwrap();
        assert_eq!(writes(dd), 2);
        set_looks(dd, &other, false).unwrap();
        assert_eq!(writes(dd), 3);

        // Without looks the file is byte for byte the one of before them.
        let plain = profile();
        set_pinned(plain.path(), &friend(1), true).unwrap();
        hide(plain.path(), &friend(2), T).unwrap();
        set_looks(plain.path(), &give(&[(&friend(3), 3)]), true).unwrap();
        forget(plain.path(), &friend(3)).unwrap();
        #[derive(Serialize)]
        struct Before<'a> {
            pinned: &'a [String],
            hidden: &'a [HiddenChat],
        }
        let prefs = load(plain.path()).unwrap();
        let want = serde_json::to_vec_pretty(&Before {
            pinned: &prefs.pinned,
            hidden: &prefs.hidden,
        })
        .unwrap();
        assert_eq!(
            std::fs::read(plain.path().join(CHAT_PREFS_FILE)).unwrap(),
            want
        );
    }

    /// Old and new: a file written before looks loads (no looks), and its
    /// pins stay through the first look; an entry this build cannot read
    /// (a number out of range, no number, a key that is no friend's chat)
    /// counts as none and never makes the pins unreadable.
    #[test]
    fn a_file_from_before_looks_loads_and_an_odd_entry_counts_as_none() {
        let dir = profile();
        let dd = dir.path();
        let file = dd.join(CHAT_PREFS_FILE);
        let (bob, carol) = (friend(1), friend(2));
        let old = serde_json::json!({
            "pinned": [bob],
            "hidden": [{"chat": carol, "at_ms": T}],
        });
        std::fs::write(&file, serde_json::to_vec_pretty(&old).unwrap()).unwrap();
        let prefs = load(dd).unwrap();
        assert!(prefs.looks.is_empty());
        assert!(prefs.is_pinned(&bob) && prefs.is_hidden(&carol, 0));
        set_looks(dd, &give(&[(&carol, 12)]), true).unwrap();
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.look(&carol), Some(12));
        assert!(prefs.is_pinned(&bob) && prefs.is_hidden(&carol, 0));

        let odd = serde_json::json!({
            "pinned": [bob],
            "looks": {
                bob.clone(): 65536,
                carol.clone(): 65535,
                friend(3): -1,
                friend(4): "7",
                friend(5): 1.5,
                friend(6): null,
                friend(7): {"look": 7},
                friend(8): [7],
                group_chat("BEEF"): 3,
                "": 4,
                "contact": 5,
                "CONTACT:AB": 6,
            },
            "a_part_of_a_later_build": true,
        });
        std::fs::write(&file, serde_json::to_vec_pretty(&odd).unwrap()).unwrap();
        let prefs = load(dd).unwrap();
        assert!(prefs.is_pinned(&bob), "the pins still read");
        assert_eq!(prefs.looks.len(), 1, "{:?}", prefs.looks);
        assert_eq!(prefs.look(&carol), Some(65535));
        // The next write keeps what was read and drops the rest.
        set_looks(dd, &give(&[(&bob, 1)]), true).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            !text.contains("65536") && !text.contains("group:") && !text.contains("CONTACT"),
            "{text}"
        );
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.looks.len(), 2, "{:?}", prefs.looks);
        assert_eq!(prefs.look(&bob), Some(1));
        assert_eq!(prefs.look(&carol), Some(65535));
        assert!(prefs.is_pinned(&bob));
    }

    /// A `looks` part in another shape (a later build's: a list, a number,
    /// a text) is no looks, and never a file that cannot be read: the pins
    /// and the deleted chats load, and a pin, a deleted chat, a look and a
    /// forget each still write. The first such write leaves the part out.
    #[test]
    fn a_looks_part_in_another_shape_never_makes_the_file_unreadable() {
        let (bob, carol, dave) = (friend(1), friend(2), friend(3));
        let parts = [
            r#"[{"chat": "contact:aa", "look": 7}]"#,
            "[]",
            "7",
            "-1",
            "1.5",
            r#""seven""#,
            "true",
            "null",
            "{}",
        ];
        type Writer = fn(&Path, &str);
        let writers: [(&str, Writer); 4] = [
            ("a pin", |dd, chat| {
                set_pinned(dd, chat, true).unwrap();
            }),
            ("a deleted chat", |dd, chat| hide(dd, chat, T + 1).unwrap()),
            ("a look", |dd, chat| {
                let kept = set_looks(dd, &[(chat.to_owned(), Some(2))], true).unwrap();
                assert_eq!(kept, [Some(2)]);
            }),
            ("a forget", |dd, _| forget(dd, &friend(1)).unwrap()),
        ];
        let dir = profile();
        let dd = dir.path();
        let file = dd.join(CHAT_PREFS_FILE);
        for part in parts {
            let text = format!(
                r#"{{"pinned": ["{bob}"], "hidden": [{{"chat": "{carol}", "at_ms": {T}}}], "looks": {part}}}"#
            );
            for (what, write) in writers {
                std::fs::write(&file, &text).unwrap();
                let prefs = load(dd).unwrap_or_else(|e| panic!("looks: {part}: {e}"));
                assert!(prefs.is_pinned(&bob), "looks: {part}");
                assert!(prefs.is_hidden(&carol, 0), "looks: {part}");
                assert!(prefs.looks.is_empty(), "looks: {part}");

                write(dd, &dave);
                let prefs = load(dd).unwrap();
                assert!(prefs.is_hidden(&carol, 0), "{what} over looks: {part}");
                assert_eq!(
                    prefs.is_pinned(&bob),
                    what != "a forget",
                    "{what} over looks: {part}"
                );
                // What was written: the three parts as this build keeps
                // them, the part it could not read left out.
                let written: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
                let looks = written.get("looks");
                if what == "a look" {
                    assert_eq!(looks, Some(&serde_json::json!({ dave.clone(): 2 })));
                } else {
                    assert_eq!(looks, None, "{what} over looks: {part}");
                }
            }
        }
    }

    /// What a removal could not forget does not stay: a call that knows
    /// the saved friends drops, in its one write, every look kept for a
    /// chat that is none of theirs, before it looks at its entries (so the
    /// places are free in the same call), and leaves out an entry that
    /// names such a chat. A call with nothing to drop and nothing to change
    /// writes nothing; pins and deleted chats are never dropped; a caller
    /// that cannot say who the friends are drops nothing.
    #[test]
    fn looks_of_chats_that_are_no_saved_friends_are_dropped_in_the_same_write() {
        let dir = profile();
        let dd = dir.path();
        let (bob, carol, dave, erin) = (friend(1), friend(2), friend(3), friend(4));
        set_looks(dd, &give(&[(&bob, 1), (&carol, 2), (&dave, 3)]), true).unwrap();
        set_pinned(dd, &dave, true).unwrap();
        hide(dd, &dave, T).unwrap();
        let started = writes(dd);

        // Dave is no saved friend any more (his removal did not forget
        // him): a call that names nobody drops his look, in one write.
        let kept = set_looks_among(dd, &[], true, &[&bob, &carol, &erin]).unwrap();
        assert!(kept.is_empty());
        assert_eq!(writes(dd), started + 1);
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.look(&dave), None);
        assert_eq!(prefs.look(&bob), Some(1));
        assert_eq!(prefs.look(&carol), Some(2));
        assert!(prefs.is_pinned(&dave) && prefs.is_hidden(&dave, 0));
        // Nothing to drop, nothing to change: no write.
        set_looks_among(dd, &[], false, &[&bob, &carol, &erin]).unwrap();
        set_looks_among(dd, &give(&[(&bob, 9)]), true, &[&bob, &carol]).unwrap();
        assert_eq!(writes(dd), started + 1);

        // Dropping and keeping are one write; an entry for a chat that is
        // no saved friend's is left out, and the answer says so.
        let kept = set_looks_among(
            dd,
            &give(&[(&erin, 5), (&dave, 6), (&carol, 7)]),
            false,
            &[&carol, &erin],
        )
        .unwrap();
        assert_eq!(kept, [Some(5), None, Some(7)]);
        assert_eq!(writes(dd), started + 2);
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.looks.len(), 2, "{:?}", prefs.looks);
        assert_eq!(prefs.look(&bob), None, "no saved friend any more");

        // A caller that cannot say who the friends are drops nothing.
        set_looks(dd, &give(&[(&dave, 6)]), true).unwrap();
        assert_eq!(load(dd).unwrap().looks.len(), 3);
        // The friends are not asked on a profile without an identity.
        let bare = tempfile::tempdir().unwrap();
        let refused = super::set_looks(bare.path(), &[], true, || panic!("asked"));
        assert!(matches!(refused, Err(AtRestError::NoIdentity)));

        // Full of what removals left behind: the looks of today's friends
        // are kept all the same, because the others go first.
        let full = profile();
        let chat = |i: usize| contact_chat(&format!("{i:064x}"));
        let left: Vec<(String, Option<u16>)> =
            (0..MAX_CHATS).map(|i| (chat(i), Some(i as u16))).collect();
        set_looks(full.path(), &left, true).unwrap();
        let new = chat(MAX_CHATS + 7);
        assert_eq!(
            set_looks(full.path(), &give(&[(&new, 70)]), true).unwrap(),
            [None],
            "full"
        );
        let first = chat(0);
        let kept = set_looks_among(full.path(), &give(&[(&new, 70)]), true, &[&first, &new]);
        assert_eq!(kept.unwrap(), [Some(70)]);
        let prefs = load(full.path()).unwrap();
        assert_eq!(prefs.looks.len(), 2);
        assert_eq!(prefs.look(&first), Some(0));
    }

    /// A contact saved anew starts with no look: `forget_look` takes the
    /// one left from before and nothing else, says whether there was one,
    /// and neither locks nor writes while there is none. A file that cannot
    /// be read is left as it is; a look that is there and cannot be removed
    /// is an error.
    #[test]
    fn forget_look_takes_only_the_look_and_writes_only_when_there_is_one() {
        // No file: nothing is made, not even the lock.
        let dir = profile();
        let dd = dir.path();
        let (bob, carol) = (friend(1), friend(2));
        let listing = |dd: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(dd)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = listing(dd);
        assert!(!forget_look(dd, &bob).unwrap());
        assert_eq!(listing(dd), before);
        assert_eq!(writes(dd), 0);

        // A look, a pin and a deleted mark: only the look goes, in one
        // write; a second call finds none and writes nothing.
        set_looks(dd, &give(&[(&bob, 41), (&carol, 42)]), true).unwrap();
        set_pinned(dd, &bob, true).unwrap();
        hide(dd, &bob, T).unwrap();
        let started = writes(dd);
        assert!(forget_look(dd, &bob).unwrap());
        assert_eq!(writes(dd), started + 1);
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.look(&bob), None);
        assert_eq!(prefs.look(&carol), Some(42));
        assert!(prefs.is_pinned(&bob) && prefs.is_hidden(&bob, 0));
        let bytes = std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap();
        assert!(!forget_look(dd, &bob).unwrap());
        assert!(!forget_look(dd, &group_chat("BEEF")).unwrap());
        assert_eq!(writes(dd), started + 1);
        assert_eq!(std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap(), bytes);

        // The last thing in the file: the file goes.
        let only = profile();
        set_looks(only.path(), &give(&[(&bob, 1)]), true).unwrap();
        assert!(forget_look(only.path(), &bob).unwrap());
        assert!(!only.path().join(CHAT_PREFS_FILE).exists());

        // A file that cannot be read shows no look: left as it is.
        let file = dd.join(CHAT_PREFS_FILE);
        std::fs::write(&file, b"{ not JSON").unwrap();
        assert!(!forget_look(dd, &carol).unwrap());
        assert_eq!(std::fs::read(&file).unwrap(), b"{ not JSON");

        // A look that is there and cannot be removed (here: a profile with
        // no identity on record, which takes no write) is an error.
        let bare = tempfile::tempdir().unwrap();
        let text = format!(r#"{{"looks": {{"{bob}": 7}}}}"#);
        std::fs::write(bare.path().join(CHAT_PREFS_FILE), &text).unwrap();
        assert!(matches!(
            forget_look(bare.path(), &bob),
            Err(AtRestError::NoIdentity)
        ));
        assert!(!forget_look(bare.path(), &carol).unwrap());
        let kept = std::fs::read_to_string(bare.path().join(CHAT_PREFS_FILE)).unwrap();
        assert_eq!(kept, text);
    }

    /// Adding a friend never waits long for a look. While another program
    /// holds the file's writer lock (it is in the middle of a write),
    /// `forget_look` waits its second, long enough for one write to end,
    /// and not the ten of the other writers; then it says that it could not
    /// and has changed nothing. With the lock free again the look goes.
    #[test]
    fn forget_look_waits_a_second_for_the_files_lock_and_not_ten() {
        use std::sync::mpsc;
        use std::time::Instant;
        let dir = profile();
        let dd = dir.path();
        let (bob, carol) = (friend(1), friend(2));
        set_looks(dd, &give(&[(&bob, 41), (&carol, 42)]), true).unwrap();
        set_pinned(dd, &bob, true).unwrap();
        let file = dd.join(CHAT_PREFS_FILE);
        let bytes = std::fs::read(&file).unwrap();
        let started = writes(dd);

        let (held, is_held) = mpsc::channel();
        let (let_go, asked_to_let_go) = mpsc::channel::<()>();
        let held_file = &file;
        let (refused, waited, none_kept) = std::thread::scope(|s| {
            s.spawn(move || {
                let lock = at_rest::lock_file(dd, held_file, Kind::ChatPrefs).unwrap();
                held.send(()).unwrap();
                // Until the other end is dropped.
                let _ = asked_to_let_go.recv();
                drop(lock);
            });
            is_held.recv().unwrap();
            let began = Instant::now();
            let refused = forget_look(dd, &bob);
            let waited = began.elapsed();
            // No look kept for the chat: no lock is asked for. (Asked for,
            // this lock would have refused it: it is held.)
            let none_kept = forget_look(dd, &friend(3));
            drop(let_go);
            (refused, waited, none_kept)
        });
        assert!(matches!(refused, Err(AtRestError::Io(_))), "{refused:?}");
        // It waited its second: a wait is never shorter on a loaded
        // machine. And not the ten seconds of the other writers, which no
        // load makes shorter either: any time under ten tells the two apart.
        assert!(
            waited >= Duration::from_millis(900),
            "gave up after {waited:?}"
        );
        assert!(waited < Duration::from_millis(9_500), "waited {waited:?}");
        assert!(matches!(none_kept, Ok(false)), "{none_kept:?}");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "nothing changed");
        assert_eq!(writes(dd), started);

        // The lock is free again: the look goes, and only the look.
        assert!(forget_look(dd, &bob).unwrap());
        let prefs = load(dd).unwrap();
        assert_eq!(prefs.look(&bob), None);
        assert_eq!(prefs.look(&carol), Some(42));
        assert!(prefs.is_pinned(&bob));
    }

    /// Privacy: in a sealed profile the looks are inside the sealed file
    /// (no key and no number readable in it), they survive the migration,
    /// and without the key a call is refused and the file stays as it was.
    #[test]
    fn looks_are_sealed_in_a_sealed_profile() {
        let dir = profile();
        let dd = dir.path();
        let key = "cd".repeat(32);
        let bob = contact_chat(&key);
        set_looks(dd, &give(&[(&bob, 48_879)]), true).unwrap();
        let plain = std::fs::read_to_string(dd.join(CHAT_PREFS_FILE)).unwrap();
        assert!(plain.contains("48879") && plain.contains(&key), "{plain}");
        seal(dd);
        let bytes = std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap();
        assert!(at_rest::is_sealed_as(Kind::ChatPrefs, &bytes), "migrated");
        assert!(!bytes.windows(key.len()).any(|w| w == key.as_bytes()));
        assert!(!bytes.windows(5).any(|w| w == b"48879"));
        assert!(!bytes.windows(5).any(|w| w == b"looks"));
        assert_eq!(load(dd).unwrap().look(&bob), Some(48_879));
        set_looks(dd, &give(&[(&friend(9), 3)]), true).unwrap();
        let bytes = std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap();
        assert!(at_rest::is_sealed_as(Kind::ChatPrefs, &bytes));
        assert_eq!(load(dd).unwrap().look(&friend(9)), Some(3));

        at_rest::forget_cached_keys(dd);
        let before = writes(dd);
        assert!(matches!(
            set_looks(dd, &give(&[(&bob, 1)]), false),
            Err(AtRestError::KeyUnavailable(_))
        ));
        assert_eq!(std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap(), bytes);
        assert_eq!(writes(dd), before, "refused: nothing written");
    }
}

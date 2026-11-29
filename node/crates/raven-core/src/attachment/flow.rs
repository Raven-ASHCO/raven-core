//! Making an offer of mine and keeping a friend's
//! (`docs/design/2026-11-attachments.md` §8.2, §8.3).
//!
//! - **Mine.** [`prepare`] seals what an app handed over into a blob,
//!   writes the blob and the row, and gives back the offer: the text that
//!   travels as a chat message. The sender tells the row the message's id
//!   once the message exists ([`sent`]), or takes everything back when it
//!   could not be made ([`discard`]).
//! - **A friend's.** [`history_body`] is what the history write calls for
//!   every body: while attachments are live, an offer of a photo, a voice
//!   note or a file that this build takes, from a verified friend who is
//!   not blocked ([`is_friend`]), becomes its stored form there (without
//!   the key), and its row is kept so the chunks can come ([`keep_offer`]).
//!   Any other, and one whose row finds no room now, stays as it came, its
//!   key with it, inside the encrypted history.
//!
//! With the gate shut nothing here sends or keeps anything: a friend's
//! offer stays as it came (phase 1a).

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};
use thiserror::Error;

use super::blob::{self, BlobError, Key};
use super::exchange::LIVE_MAX_LEN;
use super::link::Handle;
use super::offer::{self, BlobRef, Content, Frame, Offer, OfferError, LEVELS};
use super::store::{self, Chat, Row, StoreError};
use crate::attachment_gate;

/// Is `peer` someone attachments are exchanged with: a contact that is
/// verified and not blocked? Fail closed: a contact book or a block list
/// that cannot be read says no.
pub fn is_friend(data_dir: &Path, peer: &[u8; 32]) -> bool {
    matches!(
        crate::outbox::contact_admission(data_dir, peer),
        crate::outbox::ContactAdmission::Allowed(contact) if contact.pinned
    )
}

/// What an app hands over with the bytes.
#[derive(Debug, Clone)]
pub enum Media<'a> {
    /// A JPEG the app shrank and stripped.
    Photo {
        /// Words under the photo; may be empty.
        caption: &'a str,
        /// Pixels.
        width: u32,
        /// Pixels.
        height: u32,
        /// The same photo at 32 px, at most 1,536 bytes.
        preview: &'a [u8],
    },
    /// A voice note (Opus in Ogg).
    Voice {
        /// Words under the player; may be empty.
        caption: &'a str,
        /// Its length.
        duration_ms: u32,
        /// 64 loudness levels.
        levels: [u8; LEVELS],
    },
    /// A file.
    File {
        /// The type the sender's system gave.
        mime: &'a str,
        /// Its name.
        name: &'a str,
        /// Words under the file; may be empty.
        caption: &'a str,
    },
}

/// Why an attachment was not made.
#[derive(Debug, Error)]
pub enum FlowError {
    /// The gate is shut.
    #[error("{}", attachment_gate::ATTACHMENTS_HOLD)]
    Hold,
    /// Nothing to send.
    #[error("ATTACHMENT_BAD: there is nothing in it")]
    Empty,
    /// More than this build sends.
    #[error("ATTACHMENT_TOO_BIG: at most {LIVE_MAX_LEN} bytes")]
    TooBig,
    /// A photo that is not a JPEG.
    #[error("ATTACHMENT_BAD: a photo is sent as a JPEG")]
    NotJpeg,
    /// A kind this build does not make ([`attachment_gate::kind_live`]).
    #[error("ATTACHMENT_KIND: a release build sends photos only")]
    Kind,
    /// A field the offer does not take.
    #[error("ATTACHMENT_BAD: {0}")]
    Offer(#[from] OfferError),
    /// The blob could not be sealed.
    #[error("ATTACHMENT_BAD: {0}")]
    Blob(#[from] BlobError),
    /// The store refused.
    #[error("{0}")]
    Store(#[from] StoreError),
}

/// An attachment of mine, sealed and written, with the message still to
/// be made.
pub struct Prepared {
    /// Its handle: the name of its row and its blob.
    pub handle: Handle,
    /// The offer as it travels: the text of the message. It holds the key.
    pub offer: String,
}

/// JPEG's first bytes.
fn is_jpeg(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFF, 0xD8, 0xFF])
}

/// Seals `bytes` for the friend `peer`: the blob and the row are written,
/// and the offer comes back to be sent as a message.
pub fn prepare(
    data_dir: &Path,
    peer: &[u8; 32],
    bytes: &[u8],
    media: &Media<'_>,
    now_ms: u64,
) -> Result<Prepared, FlowError> {
    if !attachment_gate::attachments_live() {
        return Err(FlowError::Hold);
    }
    if bytes.is_empty() {
        return Err(FlowError::Empty);
    }
    if bytes.len() as u64 > LIVE_MAX_LEN {
        return Err(FlowError::TooBig);
    }
    let kind = match media {
        Media::Photo { .. } => offer::Kind::Photo,
        Media::Voice { .. } => offer::Kind::Voice,
        Media::File { .. } => offer::Kind::File,
    };
    if !attachment_gate::kind_live(kind) {
        return Err(FlowError::Kind);
    }
    if matches!(media, Media::Photo { .. }) && !is_jpeg(bytes) {
        return Err(FlowError::NotJpeg);
    }
    let key = Key::random();
    let sealed = blob::seal(&key, bytes)?;
    let blob = BlobRef {
        shape: sealed.shape,
        key,
        root: sealed.root(),
    };
    let offer = match media {
        Media::Photo {
            caption,
            width,
            height,
            preview,
        } => Offer::photo(blob, caption, *width, *height, preview)?,
        Media::Voice {
            caption,
            duration_ms,
            levels,
        } => Offer::voice(blob, caption, *duration_ms, *levels)?,
        Media::File {
            mime,
            name,
            caption,
        } => Offer::file(blob, mime, name, caption)?,
    };
    let text = offer.encode()?;
    // The message's id is not known yet: [`sent`] writes it.
    let row = Row::of_offer(&offer, &text, Chat::Friend(peer), &[0u8; 16], true, now_ms)
        .ok_or(StoreError::Corrupt)?;
    store::write_blob(data_dir, &offer.handle, &sealed)?;
    if let Err(e) = store::put(data_dir, &row) {
        let _ = store::remove(data_dir, &offer.handle);
        return Err(e.into());
    }
    Ok(Prepared {
        handle: offer.handle,
        offer: text,
    })
}

/// The offer of `handle` went out as message `message_id`.
pub fn sent(
    data_dir: &Path,
    handle: &Handle,
    message_id: &[u8; 16],
    now_ms: u64,
) -> Result<(), StoreError> {
    store::update(data_dir, handle, now_ms, |row| {
        row.message_id = hex::encode(message_id);
    })
    .map(|_| ())
}

/// The offer of an attachment of mine as it travels, made again from its
/// row: byte for byte the text [`prepare`] gave (an offer has one form).
/// For a send that is taken up again after the app ended: the history
/// keeps only the stored form.
pub fn offer_text(row: &Row) -> Option<String> {
    if !row.outgoing {
        return None;
    }
    let stored = row.stored()?;
    let offer = Offer {
        handle: stored.handle,
        content: stored.content,
        blob: Some(BlobRef {
            shape: stored.shape?,
            key: row.key()?,
            root: row.root()?,
        }),
    };
    let text = offer.encode().ok()?;
    (hex::encode(Sha256::digest(text.as_bytes())) == row.offer_sha256).then_some(text)
}

/// A send of the offer of `handle` sets out now: the link that carries it
/// may take the chunks along right behind the offer's answer
/// (`exchange::Exchange::link_push`), which saves a dial of its own.
pub fn offer_going(data_dir: &Path, handle: &Handle, now_ms: u64) {
    let _ = store::update(data_dir, handle, now_ms, |row| {
        if row.outgoing && matches!(row.state, store::State::Staged | store::State::Offered) {
            row.going_ms = now_ms;
        }
    });
}

/// The message of `handle` could not be made: its row and its blob go.
pub fn discard(data_dir: &Path, handle: &Handle) {
    let _ = store::remove(data_dir, handle);
}

/// What became of a friend's offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Its row is written: the chunks may come.
    New,
    /// The same offer was kept before (a copy sent again).
    Again,
    /// No row: no blob to fetch, or its handle belongs to another
    /// attachment already.
    NotKept,
    /// No row for now: the store is full, or this friend's share of it is.
    /// The offer stays as it came, and is taken up when there is room
    /// ([`adopt_kept_offers`]).
    NoRoom,
}

/// Keeps the offer the verified friend `peer` sent as message
/// `message_id`. `text` is the offer as it came.
pub fn keep_offer(
    data_dir: &Path,
    peer: &[u8; 32],
    message_id: &[u8; 16],
    offer: &Offer,
    text: &str,
    now_ms: u64,
) -> Result<Kept, StoreError> {
    keep_offer_within(
        data_dir,
        peer,
        message_id,
        offer,
        text,
        now_ms,
        store::MAX_ROWS_PER_FRIEND,
    )
}

/// [`keep_offer`] with the most rows one friend's offers may keep.
fn keep_offer_within(
    data_dir: &Path,
    peer: &[u8; 32],
    message_id: &[u8; 16],
    offer: &Offer,
    text: &str,
    now_ms: u64,
    per_friend: usize,
) -> Result<Kept, StoreError> {
    if matches!(
        offer.content,
        Content::Profile { .. } | Content::NoProfile { .. }
    ) {
        return Ok(Kept::NotKept);
    }
    let Some(row) = Row::of_offer(offer, text, Chat::Friend(peer), message_id, false, now_ms)
    else {
        return Ok(Kept::NotKept);
    };
    match store::get(data_dir, &offer.handle) {
        Ok(Some(old)) => {
            let same =
                !old.outgoing && old.peer == row.peer && old.offer_sha256 == row.offer_sha256;
            return Ok(if same { Kept::Again } else { Kept::NotKept });
        }
        Ok(None) => {}
        // A row that does not read stays for a look; the offer has none.
        Err(StoreError::Corrupt) => return Ok(Kept::NotKept),
        Err(e) => return Err(e),
    }
    // One friend's offers keep a share of the store at most. The rows are
    // only read once the store holds as many as that share (a look at the
    // folder; below it no friend can be over).
    if store::count(data_dir) >= per_friend && store::offered_by(data_dir, peer)? >= per_friend {
        return Ok(Kept::NoRoom);
    }
    match store::put(data_dir, &row) {
        Ok(()) => Ok(Kept::New),
        Err(StoreError::Full) => Ok(Kept::NoRoom),
        Err(e) => Err(e),
    }
}

/// A chat offer of a photo, a voice note or a file in `text` that this
/// build takes up ([`takes`]).
fn chat_offer(text: &str) -> Option<Offer> {
    match offer::parse_frame(text.as_bytes())? {
        Frame::Offer(offer)
            if !matches!(
                offer.content,
                Content::Profile { .. } | Content::NoProfile { .. }
            ) && takes(&offer) =>
        {
            Some(*offer)
        }
        _ => None,
    }
}

/// Does this build take a friend's chat offer up, with a row whose bytes
/// can come: a kind it takes ([`attachment_gate::kind_live`]), at most
/// [`LIVE_MAX_LEN`] bytes (what the exchange carries; no build makes a
/// larger one). Any other stays in the history as it came, and an app
/// shows it as `needs_update`: a row for it would read "offered" for ever.
fn takes(offer: &Offer) -> bool {
    attachment_gate::kind_live(offer.kind())
        && offer
            .blob
            .as_ref()
            .is_some_and(|blob| blob.shape.len() <= LIVE_MAX_LEN)
}

/// What the history keeps for the body `text` of a message with `peer`
/// (`direction` "in" or "out"): for an attachment's offer its stored form
/// and its list words ("Photo"); `None` for everything else, which is kept
/// as it is.
///
/// An offer of mine is always stored so: my rows never hold a key. A
/// friend's offer is stored so, and gets its row, while attachments are
/// live, when this build takes it ([`takes`]) and the friend is verified.
/// Any other stays as it came, its key with it inside the encrypted
/// history, for a later build to open (phase 1a): with the gate shut, of a
/// kind or a size this build does not take, from a contact who is not a
/// verified friend, and one whose row has no room now (the store is full,
/// or that friend's share of it). An error means the row could not be
/// written now: the message is not answered and comes again.
pub fn history_body(
    data_dir: &Path,
    direction: &str,
    peer: &[u8; 32],
    message_id: &[u8; 16],
    delivery: &str,
    text: &str,
    now_ms: u64,
) -> Result<Option<(String, String)>, String> {
    if !offer::is_att_text(text.as_bytes()) {
        return Ok(None);
    }
    let Some(Frame::Offer(offer)) = offer::parse_frame(text.as_bytes()) else {
        return Ok(None);
    };
    let offer = *offer;
    // A profile offer is never a chat message. One of mine is stored like
    // every offer of mine, without its key, in a row no reader shows; a
    // friend's does not come this way (`persist_profile_offer`).
    let profile = matches!(
        offer.content,
        Content::Profile { .. } | Content::NoProfile { .. }
    );
    if profile && direction != "out" {
        return Ok(None);
    }
    if direction == "out" {
        // An offer of mine: delivered now, or on its way (its delivery may
        // be written later without its body: [`message_delivered`]).
        if delivery == "delivered" {
            offer_delivered(data_dir, &offer.handle, now_ms);
        } else {
            remember_offer(message_id, &offer.handle);
        }
    }
    if direction == "in" {
        // With the gate shut, of a kind this build does not take (a
        // release build: a voice note or a file), or larger than the
        // exchange carries, it stays as it came ([`takes`]).
        if !attachment_gate::attachments_live() || !takes(&offer) {
            return Ok(None);
        }
        // Offers are taken from verified friends only (design 8.3). Anyone
        // else's stays as it came, as a build without attachments keeps
        // it: readers say only that a photo was sent, and no preview,
        // caption or size of theirs is opened or handed to an app. It is
        // taken up at the node's first start after they are verified
        // ([`adopt_kept_offers`]).
        if !is_friend(data_dir, peer) {
            return Ok(None);
        }
        let kept = keep_offer(data_dir, peer, message_id, &offer, text, now_ms)
            .map_err(|e| e.to_string())?;
        // No room for its row now: the offer stays as it came (as a
        // build without attachments keeps it), key and all, so that it
        // is not lost: it is taken up when there is room again. The
        // stored form holds no key, and could never be fetched.
        if kept == Kept::NoRoom {
            return Ok(None);
        }
    }
    let stored = offer.stored();
    let words = stored.list_words().unwrap_or_default();
    Ok(Some((stored.encode(), words)))
}

/// Attachments went live in this profile after a build that only kept
/// offers (phase 1a), or a contact whose offer was kept as it came has been
/// verified since: every verified friend's offer the history kept as it came
/// takes its stored form and gets its row, so its chunks can come. An offer
/// of anyone else stays as it came ([`history_body`]). The rows rewritten.
/// Nothing happens while the gate is shut, and nothing is written when no
/// row holds a verified friend's offer.
pub fn adopt_kept_offers(data_dir: &Path, now_ms: u64) -> Result<usize, String> {
    if !attachment_gate::attachments_live() {
        return Ok(0);
    }
    crate::chat_history::ChatHistory::rewrite_bodies_persisted(data_dir, |entry| {
        if entry.direction != "in" || !offer::is_att_text(entry.body.as_bytes()) {
            return None;
        }
        let offer = chat_offer(&entry.body)?;
        let mut peer = [0u8; 32];
        let mut mid = [0u8; 16];
        hex::decode_to_slice(&entry.peer_pub_hex, &mut peer).ok()?;
        hex::decode_to_slice(&entry.message_id_hex, &mut mid).ok()?;
        if !is_friend(data_dir, &peer) {
            return None;
        }
        // A row that cannot be written now, or has no room, leaves the
        // offer as it is: the next start tries again.
        let kept = keep_offer(data_dir, &peer, &mid, &offer, &entry.body, now_ms).ok()?;
        if kept == Kept::NoRoom {
            return None;
        }
        let stored = offer.stored();
        Some((stored.encode(), stored.list_words().unwrap_or_default()))
    })
    .map_err(|e| e.to_string())
}

/// Offers of mine on their way, by message id: the newest of this process.
/// A delivery that is written without the message's body finds its
/// attachment here ([`message_delivered`]); one it does not find is asked
/// for by the exchange a few seconds later.
static ON_THEIR_WAY: Mutex<Vec<([u8; 16], Handle)>> = Mutex::new(Vec::new());
/// Offers remembered at most.
const MAX_ON_THEIR_WAY: usize = 64;
static DELIVERED_HOOK: OnceLock<fn()> = OnceLock::new();

/// What raven-node does when an offer of mine was delivered in its own
/// process: wake the task that moves the chunks (set once; later calls are
/// ignored). Another process's delivery is found by its row.
pub fn set_delivered_hook(hook: fn()) {
    let _ = DELIVERED_HOOK.set(hook);
}

fn remember_offer(message_id: &[u8; 16], handle: &Handle) {
    let mut list = ON_THEIR_WAY.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|(mid, _)| mid != message_id);
    if list.len() >= MAX_ON_THEIR_WAY {
        list.remove(0);
    }
    list.push((*message_id, *handle));
}

/// The message `message_id` of mine was delivered: when it carried an
/// offer this process remembers, its attachment's chunks may go now. No
/// file is read for any other message.
pub fn message_delivered(data_dir: &Path, message_id: &[u8; 16], now_ms: u64) {
    let handle = {
        let mut list = ON_THEIR_WAY.lock().unwrap_or_else(|e| e.into_inner());
        let Some(at) = list.iter().position(|(mid, _)| mid == message_id) else {
            return;
        };
        list.remove(at).1
    };
    offer_delivered(data_dir, &handle, now_ms);
}

/// The offer of the attachment `handle` of mine reached the friend's node:
/// its row says so (the exchange pushes every chunk at once, without
/// asking first), and raven-node's task is woken when this is its process.
fn offer_delivered(data_dir: &Path, handle: &Handle, now_ms: u64) {
    if !attachment_gate::attachments_live() {
        return;
    }
    ON_THEIR_WAY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(_, h)| h != handle);
    let _ = store::update(data_dir, handle, now_ms, |row| {
        if row.outgoing && row.state == store::State::Staged {
            row.state = store::State::Offered;
        }
    });
    if let Some(hook) = DELIVERED_HOOK.get() {
        hook();
    }
}

/// Is a copy of a friend's offer that came again under the same message id
/// another offer than the one kept: the same handle with another key, root
/// or pad? (What a reader shows is compared by the history itself.)
pub fn copy_differs(data_dir: &Path, text: &str) -> bool {
    let Some(offer) = chat_offer(text) else {
        return false;
    };
    match store::get(data_dir, &offer.handle) {
        Ok(Some(row)) => row.offer_sha256 != hex::encode(Sha256::digest(text.as_bytes())),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment::store::State;

    fn jpeg(len: usize) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        bytes[..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        bytes
    }

    const FRIEND: [u8; 32] = [7u8; 32];

    fn photo<'a>() -> Media<'a> {
        Media::Photo {
            caption: "the bridge",
            width: 1_600,
            height: 1_200,
            preview: &[1, 2, 3, 4],
        }
    }

    /// The lab switch for this test's thread; back to the variables when
    /// dropped. A release build reads no switch: it follows its const (on
    /// since 2026-11-28), and the test runs there too; `None` only while
    /// the gate is shut all the same.
    struct Live;
    impl Live {
        fn on() -> Option<Live> {
            attachment_gate::set_lab_attachments_for_this_thread(Some(true));
            let live = Live;
            attachment_gate::attachments_live().then_some(live)
        }
    }
    impl Drop for Live {
        fn drop(&mut self) {
            attachment_gate::set_lab_attachments_for_this_thread(None);
        }
    }

    #[test]
    fn nothing_is_prepared_while_the_gate_is_shut() {
        if !cfg!(debug_assertions) {
            // A release build follows its const alone: the gate is open
            // there, and no switch shuts it.
            return;
        }
        attachment_gate::set_lab_attachments_for_this_thread(Some(false));
        let dir = tempfile::tempdir().unwrap();
        let got = prepare(dir.path(), &FRIEND, &jpeg(1_000), &photo(), 1);
        attachment_gate::set_lab_attachments_for_this_thread(None);
        assert!(matches!(got, Err(FlowError::Hold)));
        assert!(store::list(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn a_photo_of_mine_is_sealed_written_and_offered() {
        let Some(_live) = Live::on() else { return };
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let bytes = jpeg(300_000);
        let made = prepare(d, &FRIEND, &bytes, &photo(), 10).unwrap();
        assert_eq!(made.offer.len(), offer::OFFER_LEN);
        let row = store::get(d, &made.handle).unwrap().unwrap();
        assert!(row.outgoing);
        assert_eq!(row.state, State::Staged);
        assert_eq!(row.peer_key(), Some(FRIEND));
        assert_eq!(row.message_id_bytes(), Some([0u8; 16]));
        sent(d, &made.handle, &[9u8; 16], 11).unwrap();
        let row = store::get(d, &made.handle).unwrap().unwrap();
        assert_eq!(row.message_id_bytes(), Some([9u8; 16]));
        // The offer can be made again from the row, byte for byte.
        assert_eq!(offer_text(&row).as_deref(), Some(made.offer.as_str()));
        // What was written opens to what was handed over.
        let back = store::read_plain(d, &row, 0, bytes.len()).unwrap();
        assert_eq!(&back[..], &bytes[..]);
        assert!(store::opens(d, &row).unwrap());
        // The history keeps the stored form: no key, no root.
        let (body, words) = history_body(d, "out", &FRIEND, &[9u8; 16], "queued", &made.offer, 12)
            .unwrap()
            .unwrap();
        assert_eq!(words, "Photo");
        assert!(body.starts_with("RVNATT/1 ref\n"));
        let key = hex::encode(row.key().unwrap().bytes());
        let root = hex::encode(row.root().unwrap());
        assert!(!body.contains(&key) && !body.contains(&root));
        assert!(made.offer.contains(&key));
        // Taken back: nothing stays.
        discard(d, &made.handle);
        assert!(store::get(d, &made.handle).unwrap().is_none());
        assert!(!store::blob_dir(d, &made.handle).exists());
    }

    #[test]
    fn what_cannot_be_sent_is_refused_and_nothing_is_written() {
        let Some(_live) = Live::on() else { return };
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert!(matches!(
            prepare(d, &FRIEND, &[], &photo(), 1),
            Err(FlowError::Empty)
        ));
        assert!(matches!(
            prepare(d, &FRIEND, &jpeg(LIVE_MAX_LEN as usize + 1), &photo(), 1),
            Err(FlowError::TooBig)
        ));
        assert!(matches!(
            prepare(d, &FRIEND, &[0u8; 100], &photo(), 1),
            Err(FlowError::NotJpeg)
        ));
        let long = "x".repeat(offer::MAX_CAPTION_BYTES + 1);
        let bad = Media::Photo {
            caption: &long,
            width: 10,
            height: 10,
            preview: &[],
        };
        assert!(matches!(
            prepare(d, &FRIEND, &jpeg(100), &bad, 1),
            Err(FlowError::Offer(_))
        ));
        assert!(store::list(d).unwrap().is_empty());
        assert!(
            !d.join(store::BLOBS_DIR).exists()
                || std::fs::read_dir(d.join(store::BLOBS_DIR)).unwrap().count() == 0
        );
    }

    #[test]
    fn a_friends_offer_is_kept_once() {
        let Some(_live) = Live::on() else { return };
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let made = prepare(a.path(), &FRIEND, &jpeg(100_000), &photo(), 1).unwrap();
        let offer = chat_offer(&made.offer).unwrap();
        let d = b.path();
        let mid = [3u8; 16];
        assert_eq!(
            keep_offer(d, &FRIEND, &mid, &offer, &made.offer, 5).unwrap(),
            Kept::New
        );
        let row = store::get(d, &made.handle).unwrap().unwrap();
        assert!(!row.outgoing);
        assert_eq!(row.state, State::Incoming);
        assert_eq!(row.message_id_bytes(), Some(mid));
        // The same offer again: nothing changes.
        assert_eq!(
            keep_offer(d, &FRIEND, &mid, &offer, &made.offer, 6).unwrap(),
            Kept::Again
        );
        assert!(!copy_differs(d, &made.offer));
        // Another friend names the same handle: the first row stays.
        assert_eq!(
            keep_offer(d, &[8u8; 32], &mid, &offer, &made.offer, 7).unwrap(),
            Kept::NotKept
        );
        assert_eq!(store::get(d, &made.handle).unwrap().unwrap(), row);
        // An offer with the same handle and other bytes is another offer.
        let other = prepare(a.path(), &FRIEND, &jpeg(100_000), &photo(), 2).unwrap();
        assert!(
            !copy_differs(d, &other.offer),
            "no row: nothing to differ from"
        );
        assert_eq!(store::list(d).unwrap().len(), 1);
    }

    /// A release build takes photos only of the three chat kinds: a
    /// verified friend's voice note or file stays in the history as it
    /// came (an app shows it as `needs_update`), gets no row and is not
    /// taken up at a start, and none of mine is made. A debug build's
    /// kinds take each. It runs in both builds: the friend's voice note and
    /// file are offers made by hand (a release build makes neither).
    #[test]
    fn a_release_build_keeps_a_voice_note_or_a_file_as_it_came() {
        let Some(_live) = Live::on() else { return };
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let d = b.path();
        let book = format!(
            r#"[{{"petname":"Friend","pub_hex":"{}","address":"","pinned":true}}]"#,
            hex::encode(FRIEND)
        );
        std::fs::write(d.join("contacts.json"), book).unwrap();
        let voice = Media::Voice {
            caption: "",
            duration_ms: 4_000,
            levels: [7; LEVELS],
        };
        let file = Media::File {
            mime: "application/pdf",
            name: "plan.pdf",
            caption: "",
        };
        // What a debug build makes for them: their offers, sealed and all.
        let made = |salt: u8, media: &Media| {
            let key = Key::from_bytes([salt; blob::KEY_LEN]);
            let sealed = blob::seal(&key, &jpeg(20_000)).unwrap();
            let blob = BlobRef {
                shape: sealed.shape,
                key,
                root: sealed.root(),
            };
            let offer = match media {
                Media::Voice {
                    caption,
                    duration_ms,
                    levels,
                } => Offer::voice(blob, caption, *duration_ms, *levels),
                Media::File {
                    mime,
                    name,
                    caption,
                } => Offer::file(blob, mime, name, caption),
                Media::Photo { .. } => unreachable!("a photo is prepared"),
            }
            .unwrap();
            (offer.handle, offer.encode().unwrap())
        };
        let (v, f) = (made(1, &voice), made(2, &file));
        let p = prepare(a.path(), &FRIEND, &jpeg(20_000), &photo(), 1).unwrap();
        let take =
            |n: u8, offer: &str| history_body(d, "in", &FRIEND, &[n; 16], "received", offer, 5);
        attachment_gate::set_release_kinds_for_this_thread(true);
        let (voice_kept, file_kept, photo_kept) = (take(1, &v.1), take(2, &f.1), take(3, &p.offer));
        let adopted = (chat_offer(&v.1).is_some(), chat_offer(&f.1).is_some());
        let mine = prepare(d, &FRIEND, &jpeg(1_000), &voice, 6);
        attachment_gate::set_release_kinds_for_this_thread(false);
        assert!(matches!(voice_kept, Ok(None)), "{voice_kept:?}");
        assert!(matches!(file_kept, Ok(None)), "{file_kept:?}");
        assert!(matches!(photo_kept, Ok(Some(_))), "{photo_kept:?}");
        assert_eq!(adopted, (false, false), "taken up at a start");
        assert!(matches!(mine, Err(FlowError::Kind)));
        assert!(store::get(d, &v.0).unwrap().is_none());
        assert!(store::get(d, &f.0).unwrap().is_none());
        assert!(store::get(d, &p.handle).unwrap().is_some());
        assert_eq!(store::count(d), 1, "nothing of mine was written");
        if attachment_gate::kind_live(offer::Kind::Voice) {
            // A debug build's kinds: the voice note is taken.
            assert!(matches!(take(1, &v.1), Ok(Some(_))));
            assert!(store::get(d, &v.0).unwrap().is_some());
        }
    }

    /// One friend's offers keep a share of the store and no more: the next
    /// one finds no room, while another friend's is kept. Its offer is not
    /// lost: the history keeps it as it came, key and all (never the
    /// stored form, which could not be fetched), and it gets its row once
    /// there is room again.
    #[test]
    fn one_friends_offers_keep_their_share_of_the_store_and_no_more() {
        let Some(_live) = Live::on() else { return };
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let d = b.path();
        let other: [u8; 32] = [8u8; 32];
        let offers: Vec<(Handle, String)> = (0..5)
            .map(|i| {
                let made = prepare(a.path(), &FRIEND, &jpeg(10_000 + i), &photo(), 1).unwrap();
                (made.handle, made.offer)
            })
            .collect();
        let keep = |from: &[u8; 32], n: usize, share: usize| {
            let offer = chat_offer(&offers[n].1).unwrap();
            keep_offer_within(d, from, &[n as u8; 16], &offer, &offers[n].1, 5, share).unwrap()
        };
        for n in 0..3 {
            assert_eq!(keep(&FRIEND, n, 3), Kept::New);
        }
        assert_eq!(store::offered_by(d, &FRIEND).unwrap(), 3);
        assert_eq!(
            keep(&FRIEND, 3, 3),
            Kept::NoRoom,
            "the friend's share is used up"
        );
        assert!(store::get(d, &offers[3].0).unwrap().is_none());
        // One it sent before is still known as kept; another friend's has room.
        assert_eq!(keep(&FRIEND, 0, 3), Kept::Again);
        assert_eq!(keep(&other, 4, 3), Kept::New);
        assert_eq!(store::offered_by(d, &other).unwrap(), 1);
        assert_eq!(store::count(d), 4);
        // Rows of mine to that friend do not count against it.
        prepare(d, &FRIEND, &jpeg(9_000), &photo(), 6).unwrap();
        assert_eq!(store::offered_by(d, &FRIEND).unwrap(), 3);
        // Room again (one of its photos went with its message): kept now.
        store::remove(d, &offers[1].0).unwrap();
        assert_eq!(keep(&FRIEND, 3, 3), Kept::New);
        // The whole store's limit says no room too, never "not kept".
        assert_eq!(store::MAX_ROWS_PER_FRIEND * 4, store::MAX_ROWS);
    }

    /// A verified friend's offer larger than the exchange carries (no build
    /// makes one) gets no row, whose bytes would never come and which would
    /// read "offered" for ever: it stays in the history as it came (an app
    /// shows it as `needs_update`) and is not taken up at a start. One of
    /// exactly the most gets its row.
    #[test]
    fn an_offer_larger_than_the_exchange_carries_stays_as_it_came() {
        let Some(_live) = Live::on() else { return };
        let home = tempfile::tempdir().unwrap();
        let d = home.path();
        let book = format!(
            r#"[{{"petname":"Friend","pub_hex":"{}","address":"","pinned":true}}]"#,
            hex::encode(FRIEND)
        );
        std::fs::write(d.join("contacts.json"), book).unwrap();
        let offer_of = |len: u64, salt: u8| {
            let blob = BlobRef {
                shape: blob::Shape::of(len).unwrap(),
                key: Key::from_bytes([salt; blob::KEY_LEN]),
                root: [salt; 32],
            };
            let offer = Offer::photo(blob, "", 800, 600, &[1, 2]).unwrap();
            (offer.handle, offer.encode().unwrap())
        };
        let (big, big_text) = offer_of(LIVE_MAX_LEN + 1, 1);
        let (most, most_text) = offer_of(LIVE_MAX_LEN, 2);
        let take =
            |n: u8, text: &str| history_body(d, "in", &FRIEND, &[n; 16], "received", text, 5);
        assert!(matches!(take(1, &big_text), Ok(None)), "kept as it came");
        assert!(store::get(d, &big).unwrap().is_none(), "a row");
        assert!(chat_offer(&big_text).is_none(), "taken up at a start");
        assert!(matches!(take(2, &most_text), Ok(Some(_))));
        assert!(store::get(d, &most).unwrap().is_some());
        assert!(chat_offer(&most_text).is_some());
    }
}

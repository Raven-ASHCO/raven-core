//! Indexed send: LanDial (Noise XX) or InternetDial (RIH1) + PairInit + ACK.
//!
//! Never uses `unsafe-demo-crypto` / public-key-derived `seal_message`.
//! Lab import files are optional leftovers; the live path uses RLB1 on the socket.
//! InternetDial is lab-gated and is not a WAN claim.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use raven_core::device_cert::{ensure_local_device_certificate, DeviceCertificate, DeviceRegistry};
use raven_core::envelope::Envelope;
use raven_core::identity::Identity;
use raven_core::indexed_session_store::{
    AuthorizedEndpointDevice, EndpointOutboundKind, IndexedSessionRecordKey, IndexedSessionStore,
};
use raven_core::ipc::{ipc_endpoint, IpcRequest, IpcResponse, IPC_VERSION};
use raven_core::lan_dispatch::{
    cache_peer_bundle, create_initiator_pair_init, find_confirmed_peer_session,
    find_sendable_peer_session, load_cached_peer_bundle, parse_peer_offer, wrap_pair_init,
};
use raven_core::outbox::{
    abandon_undelivered_to_peer, accept_sealed_ack, ack_frames, clear_object_routes,
    envelope_expires_at, finish_outbound_delivered, first_ack_frame, give_up_outbound,
    outbound_already_delivered, park_or_give_up_expired, peer_lineage_denied, record_object_routes,
    record_outbound_delivered, send_lock_busy, CarrierChoice, DeliveryPath, ExpiredMessage, GiveUp,
    OutboxCarrier, OutboxRoute, PeerSendLock, ACK_FOR_ANOTHER_MESSAGE, CONTACT_NOT_VERIFIED,
    HISTORY_FAILED,
};
use raven_core::pair_init_lan_oob::{classify_packed_envelope, PairInitOobClassify};
use raven_core::paths::PRIMARY_DEVICE_ID;
use raven_core::route_memory;
use raven_core::sanitize::sanitize_terminal_line;
use raven_core::session_reset::{
    apply_query_replies, note_presented_cert, run_reset_step, session_query_frame,
    session_reset_live_enabled, QueryOutcome, ResetEnv, ResetIo, ResetStep,
};

use super::ext::{
    earlier_undelivered_text, friendly_send_error, may_have_arrived_text, not_sent_text,
    offline_stage_full_text, parked_text, peer_reset_unreachable_text, queue_full_text,
    queued_text, quoted_preview, recorded_locally_failed_text, unconfirmed_text, ResetWhy,
    RetryNote, SendCtx,
};
use super::trace_delivery;

// Shared palette (NO_COLOR / non-TTY aware), clock and strict pub_hex parser.
use super::{now_ms, parse_pub_hex_strict as parse_pub_hex, C_BOLD, C_DIM, C_GREEN, C_RESET};

const DEVICE_ID: &str = PRIMARY_DEVICE_ID;
const PEER_CERT_CACHE: &str = "peer_device_certs.json";
/// Mirrors raven-core `lan_dispatch::MAX_TRUSTED_PEER_CERT_KEYS`: the lab
/// import must not grow the shared peer cert cache past the production cap.
const MAX_PEER_CERT_CACHE_KEYS: usize = 256;
/// Longest one `ash send` waits for another send from this profile to the same
/// peer (another `ash send`, or raven-node's outbox retrying it; see
/// [`acquire_send_lock`]). A quarter of the 120 s it was, since no send
/// holds the lock across its message dial any more ([`SendLockHold`], T13
/// b): store work holds it, and an earlier row's own dial, a PairInit or a
/// session reset step. A burst of sends to one friend from several programs
/// still waits on each other's store work.
const PEER_SEND_LOCK_WAIT: Duration = Duration::from_secs(30);
/// How long a send waits to take the lock again after a dial, to record
/// what came back ([`SendLockHold::around`]).
const SEND_LOCK_RETAKE_WAIT: Duration = Duration::from_secs(30);
/// Messages that may wait for one unreachable peer at once (queued or sent
/// without an ACK). Well inside the receiver's skipped-key window
/// (`MAX_SKIPPED_KEYS`) and the shared outbound stage (`MAX_STAGE_ENTRIES`).
const MAX_QUEUED_PER_PEER: usize = 32;
/// Offline queueing (to any peer) stops this short of the shared outbound stage
/// (`MAX_STAGE_ENTRIES` = 256 bodies, about 4 MiB), so queues for unreachable
/// contacts can never block sends to reachable ones.
const OFFLINE_STAGE_MAX_ENTRIES: usize = 192;
const OFFLINE_STAGE_MAX_BYTES: usize = 3 * 1024 * 1024;
/// Bindings and JSON framing of one stage entry beside its body (generous).
const STAGE_ENTRY_OVERHEAD: usize = 512;

/// The per-peer send lock shared with raven-node's outbox worker
/// ([`raven_core::outbox::PeerSendLock`]): pairing (first contact), the retry
/// of an earlier queued message, staging the new one and its dial run under it.
/// Without it, concurrent senders interleave in ways the store can only refuse
/// (two first-contact sends each ran PairInit; a burst lost texts to the single
/// outstanding-message slot). Under the lock the second sender finds the first
/// one's confirmed session and reuses it, and a burst goes out one by one.
///
/// It is taken *after* the RLB1 probe, so waiting on an unreachable peer is not
/// serialised, and an offline send (stage only, no dial) holds it just briefly.
/// Held per peer, so sends to different peers never wait on each other.
pub(crate) fn acquire_send_lock(
    data_dir: &Path,
    peer_device: &[u8; 32],
) -> Result<PeerSendLock, String> {
    acquire_send_lock_within(data_dir, peer_device, PEER_SEND_LOCK_WAIT)
}

/// [`acquire_send_lock`] for a send to `who`: when the lock is not free at
/// once, say so on stderr (one plain line) before the bounded wait, so a send
/// that waits behind raven-node's background retry (or another terminal) does
/// not look frozen.
fn acquire_send_lock_noting(
    data_dir: &Path,
    peer_device: &[u8; 32],
    who: &str,
) -> Result<PeerSendLock, String> {
    let started = Instant::now();
    let mut waited = false;
    let got = acquire_send_lock_noting_within(
        data_dir,
        peer_device,
        who,
        PEER_SEND_LOCK_WAIT,
        &mut |l| {
            waited = true;
            eprintln!("{C_DIM}{l}{C_RESET}")
        },
    );
    if waited {
        send_note(
            peer_device,
            &match &got {
                Ok(_) => format!("send lock: waited {:.1} s", started.elapsed().as_secs_f64()),
                Err(_) => format!(
                    "send lock: still taken after {} s; not sent",
                    PEER_SEND_LOCK_WAIT.as_secs()
                ),
            },
        );
    }
    got
}

fn acquire_send_lock_noting_within(
    data_dir: &Path,
    peer_device: &[u8; 32],
    who: &str,
    wait: Duration,
    note: &mut dyn FnMut(&str),
) -> Result<PeerSendLock, String> {
    match PeerSendLock::acquire_within(data_dir, peer_device, Duration::ZERO) {
        Ok(lock) => return Ok(lock),
        Err(e) if !send_lock_busy(&e) => {
            return Err(format!("NOT SENT, nothing queued: send lock: {e}"));
        }
        Err(_) => {}
    }
    note(&send_lock_waiting_text(who, wait));
    // In short turns, so that Keep watch's pause of the app, come while
    // the send waits for the lock, holds it before it takes the lock (as
    // [`wait_while_sends_paused`] holds a send before it takes it first);
    // the time it waits for the resume does not count.
    let mut until = Instant::now() + wait;
    loop {
        let began = Instant::now();
        wait_while_sends_paused(data_dir, peer_device);
        until += began.elapsed();
        let left = until.saturating_duration_since(Instant::now());
        let turn = left.min(SEND_LOCK_TURN);
        match PeerSendLock::acquire_within(data_dir, peer_device, turn) {
            Ok(lock) => return Ok(lock),
            Err(e) if send_lock_busy(&e) && left > turn => {}
            Err(e) => return Err(send_lock_refusal(&e, wait)),
        }
    }
}

/// How long one turn of [`acquire_send_lock_noting_within`]'s wait lasts.
const SEND_LOCK_TURN: Duration = Duration::from_millis(250);

/// The one line a send prints while it waits for the per-peer send lock.
fn send_lock_waiting_text(who: &str, wait: Duration) -> String {
    format!(
        "waiting: another send to {who} is in progress (raven-node retrying an earlier \
         message, or another terminal); this waits at most {}s",
        wait.as_secs()
    )
}

fn acquire_send_lock_within(
    data_dir: &Path,
    peer_device: &[u8; 32],
    wait: Duration,
) -> Result<PeerSendLock, String> {
    PeerSendLock::acquire_within(data_dir, peer_device, wait)
        .map_err(|e| send_lock_refusal(&e, wait))
}

/// Why a send did not get the friend's send lock within `wait`.
fn send_lock_refusal(e: &str, wait: Duration) -> String {
    if send_lock_busy(e) {
        format!(
            "NOT SENT, nothing queued: another `ash send` to this peer from this \
             profile (or raven-node's outbox retrying an earlier message) was still \
             running after {}s; try again shortly",
            wait.as_secs()
        )
    } else {
        format!("NOT SENT, nothing queued: send lock: {e}")
    }
}

/// The friend's send lock as a send holds it (T13 b, Tor messaging audit
/// 2026-11): for the store work, let go for each message dial, and taken
/// again to record what came back, as raven-node's outbox holds it. A send
/// held it across every Tor dial, so the outbox could not record its own
/// dials' receipts meanwhile (and the ACKs owed to the friend backed off).
/// A PairInit and a session reset step keep it (single writer).
pub(crate) struct SendLockHold<'a> {
    data_dir: &'a Path,
    peer: [u8; 32],
    held: std::cell::RefCell<Option<PeerSendLock>>,
}

impl<'a> SendLockHold<'a> {
    pub(crate) fn new(data_dir: &'a Path, peer: [u8; 32], lock: PeerSendLock) -> Self {
        Self {
            data_dir,
            peer,
            held: std::cell::RefCell::new(Some(lock)),
        }
    }

    /// `dial` with the lock let go, then taken again (waiting at most
    /// [`SEND_LOCK_RETAKE_WAIT`]: raven-node's outbox and other sends hold
    /// it for store work only). Should it not come back in time the send
    /// records without it: each store write is a transaction of its own, and
    /// an ACK recorded twice is a duplicate.
    fn around<T>(&self, dial: impl FnOnce() -> T) -> T {
        drop(self.held.borrow_mut().take());
        let out = dial();
        let again = PeerSendLock::acquire_within(self.data_dir, &self.peer, SEND_LOCK_RETAKE_WAIT);
        *self.held.borrow_mut() = again.ok();
        out
    }
}

/// Keep watch's pause of the app (raven-client's `node.pause` in the client
/// engine, iOS): the profiles whose sends wait in this process before their
/// first store work after the look at the friend
/// ([`wait_while_sends_paused`]), the threads that wait there now, and the
/// threads of sends that look at their friend now ([`LookingAtFriend`]).
/// iOS ends an app it suspends while the app holds a file lock in the app
/// group's folder (0xdead10cc): a send that waits there or looks holds no
/// lock and has no store open.
struct SendPause {
    paused: Vec<std::path::PathBuf>,
    waiting: Vec<std::thread::ThreadId>,
    looking: Vec<std::thread::ThreadId>,
    /// How many pauses began for each profile in this process
    /// ([`pause_sends`]): a look at a friend that one came into is made
    /// again ([`LookingAtFriend::end`]).
    begun: Vec<(std::path::PathBuf, u64)>,
}

impl SendPause {
    fn begun(&self, data_dir: &Path) -> u64 {
        self.begun
            .iter()
            .find(|(d, _)| d == data_dir)
            .map_or(0, |(_, n)| *n)
    }
}

static SEND_PAUSE: std::sync::Mutex<SendPause> = std::sync::Mutex::new(SendPause {
    paused: Vec::new(),
    waiting: Vec::new(),
    looking: Vec::new(),
    begun: Vec::new(),
});
static SEND_PAUSE_ENDED: std::sync::Condvar = std::sync::Condvar::new();

fn send_pause() -> std::sync::MutexGuard<'static, SendPause> {
    SEND_PAUSE.lock().unwrap_or_else(|e| e.into_inner())
}

/// From now on a send of this process to a friend of the profile in
/// `data_dir` (named as the send names it) waits before it takes the
/// friend's send lock, until [`resume_sends`].
#[cfg_attr(not(feature = "engine"), allow(dead_code))]
pub(crate) fn pause_sends(data_dir: &Path) {
    let mut p = send_pause();
    match p.begun.iter_mut().find(|(d, _)| d == data_dir) {
        Some((_, n)) => *n += 1,
        None => p.begun.push((data_dir.to_path_buf(), 1)),
    }
    if !p.paused.iter().any(|d| d == data_dir) {
        p.paused.push(data_dir.to_path_buf());
    }
}

/// The pause of `data_dir` ends: the sends that wait go on.
#[cfg_attr(not(feature = "engine"), allow(dead_code))]
pub(crate) fn resume_sends(data_dir: &Path) {
    send_pause().paused.retain(|d| d != data_dir);
    SEND_PAUSE_ENDED.notify_all();
}

/// Whether the send on the thread `thread` holds no lock and no store now:
/// it waits for a pause to end, or looks at its friend.
#[cfg_attr(not(feature = "engine"), allow(dead_code))]
pub(crate) fn send_holds_nothing(thread: std::thread::ThreadId) -> bool {
    let p = send_pause();
    p.waiting.contains(&thread) || p.looking.contains(&thread)
}

/// A send's look at its friend, on the send's thread: the questions to
/// raven-node about the friend and the probes of its routes, all over the
/// profile's socket (a route's own probes run on threads of their own and
/// open no store). Keep watch's pause does not wait for such a send
/// ([`send_holds_nothing`]); it waits after its look if the pause still
/// holds then ([`Self::end`]).
struct LookingAtFriend {
    thread: std::thread::ThreadId,
    /// The pauses of its profile begun as the look began
    /// ([`SendPause::begun`]), and whether the profile was paused then.
    pauses: u64,
    paused: bool,
}

/// The most looks of one send at its friend ([`LookingAtFriend::end`]).
const MOST_LOOKS: u32 = 3;

impl LookingAtFriend {
    fn start(data_dir: &Path) -> Self {
        let thread = std::thread::current().id();
        let mut p = send_pause();
        p.looking.push(thread);
        Self {
            thread,
            pauses: p.begun(data_dir),
            paused: p.paused.iter().any(|d| d == data_dir),
        }
    }

    /// The look is over: the send waits while Keep watch's pause holds its
    /// profile ([`wait_while_sends_paused`]), holding nothing. Whether a
    /// pause came into the look or its wait: the app was in the background
    /// meanwhile, perhaps suspended for hours, so what the look saw (what
    /// raven-node saw of the friend, the probes and the friend's offer,
    /// whether the message could be queued) may be old or from another
    /// network, and the send looks again. The routes it tries are still
    /// those the send began with.
    fn end(self, data_dir: &Path, peer: &[u8; 32]) -> bool {
        let (pauses, paused) = (self.pauses, self.paused);
        drop(self);
        wait_while_sends_paused(data_dir, peer);
        paused || send_pause().begun(data_dir) != pauses
    }
}

impl Drop for LookingAtFriend {
    fn drop(&mut self) {
        let mut p = send_pause();
        if let Some(at) = p.looking.iter().position(|t| *t == self.thread) {
            p.looking.swap_remove(at);
        }
    }
}

/// Waits while [`pause_sends`] holds the profile in `data_dir` (a send to
/// `peer`). Called with nothing held: after the look at the friend, before
/// the send's first store work from there.
fn wait_while_sends_paused(data_dir: &Path, peer: &[u8; 32]) {
    let paused = |p: &SendPause| p.paused.iter().any(|d| d == data_dir);
    if !paused(&send_pause()) {
        return;
    }
    send_note(peer, "send waits: Raven is in the background");
    let began = Instant::now();
    let me = std::thread::current().id();
    {
        let mut p = send_pause();
        p.waiting.push(me);
        while paused(&p) {
            p = SEND_PAUSE_ENDED.wait(p).unwrap_or_else(|e| e.into_inner());
        }
        p.waiting.retain(|t| *t != me);
    }
    send_note(
        peer,
        &format!("send goes on after {} ms", began.elapsed().as_millis()),
    );
}

/// Where the send path's notes go besides the terminal (D1 b, Tor
/// messaging audit 2026-11): the engine points it at raven-node's log, as
/// an iPhone keeps no stdout or stderr. Each note names the friend by key
/// (the log shows its short tag only) and holds counts, times and codes,
/// never a message's text or an address.
pub type SendNoteSink = fn(&[u8; 32], &str);

static SEND_NOTE_SINK: std::sync::RwLock<Option<SendNoteSink>> = std::sync::RwLock::new(None);

/// Send the send path's notes to `sink` from now on, in this process (the
/// engine, `engine_bridge::set_send_note_sink`).
#[cfg_attr(not(feature = "engine"), allow(dead_code))]
pub fn set_send_note_sink(sink: SendNoteSink) {
    *SEND_NOTE_SINK.write().unwrap_or_else(|e| e.into_inner()) = Some(sink);
}

/// One note about a send to `peer` for the sink, when one is set.
fn send_note(peer: &[u8; 32], line: &str) {
    let sink = *SEND_NOTE_SINK.read().unwrap_or_else(|e| e.into_inner());
    if let Some(sink) = sink {
        sink(peer, line);
    }
}

/// What the app engine asks to be told once: the id of this thread's new
/// message, just before the send writes the message's stage and its own
/// history row under it. The engine keeps a message as not sent, under an
/// id of its own, from the moment it takes it; on this word it gives that
/// row the message's id (`ChatHistory::rename_outbound_row`), so that the
/// send's own write lands on the same row and a process end at any point
/// leaves the message in the history exactly once.
pub(super) type OwnIdNote = Box<dyn FnOnce(&[u8; 16])>;

thread_local! {
    /// Per thread, as a send runs on its caller's thread. No terminal
    /// command sets one.
    static OWN_ID_NOTE: std::cell::RefCell<Option<OwnIdNote>> =
        const { std::cell::RefCell::new(None) };
}

/// Holds this thread's note for one send (the engine,
/// `engine_bridge::send_to_contact_noting`): a note the send never called,
/// as it wrote no row, goes with it.
#[cfg_attr(not(feature = "engine"), allow(dead_code))]
pub(super) struct OwnIdNoteGuard(());

#[cfg_attr(not(feature = "engine"), allow(dead_code))]
impl OwnIdNoteGuard {
    pub(super) fn set(note: OwnIdNote) -> Self {
        OWN_ID_NOTE.with(|slot| *slot.borrow_mut() = Some(note));
        Self(())
    }
}

impl Drop for OwnIdNoteGuard {
    fn drop(&mut self) {
        let unused = OWN_ID_NOTE.with(|slot| slot.borrow_mut().take());
        drop(unused);
    }
}

/// The new message has its id `mid`, and the send is about to write its
/// stage and its history row under it: tell whoever asked, once. The send
/// holds the outbound stage lock here and no history lock, so the one told
/// may write the history (the order of the send's own write) and must not
/// wait for another send.
fn tell_own_id(mid: &[u8; 16]) {
    // Taken out before it runs: it is told once, and may not come back here.
    let note = OWN_ID_NOTE.with(|slot| slot.borrow_mut().take());
    if let Some(note) = note {
        note(mid);
    }
}

/// What the app engine and the terminal app ask to be told once, on this
/// thread: this send's own message is sealed and staged, the friend's send
/// lock is let go, and the message's dial begins ([`SendLockHold::around`]);
/// `true` when it goes over Tor. From this word on their next send to the
/// same friend may be sealed behind it: over Tor raven-node carries both on
/// one kept link, each answered about one round trip after it was written
/// (raven-node `onion/warm.rs`, pipelining), where a burst used to cost one
/// round trip more for every message before it. The next send takes this
/// message along, before its own, as it takes every earlier message of the
/// session that has no answer yet (T1 a; this one, still prepared, is handed
/// to the queue first, and its own handoff then finds it handed over): the
/// friend answers the copy as the message it holds, and whichever link
/// reaches the friend, the kept one or a fresh one after it closed, brings
/// the messages in the order they were written. A send that never dials its
/// own message (queued for a friend out of reach, refused) never says it:
/// its end says the same.
pub(super) type OnItsWayNote = Box<dyn FnOnce(bool)>;

thread_local! {
    /// Per thread, as a send runs on its caller's thread. No terminal
    /// command sets one; the terminal app does, for a friend's send
    /// (tui/workers.rs, `SendLines`).
    static ON_ITS_WAY_NOTE: std::cell::RefCell<Option<OnItsWayNote>> =
        const { std::cell::RefCell::new(None) };
}

/// Holds this thread's note for one send (the engine,
/// `engine_bridge::note_on_its_way`; the terminal app, tui/bridge.rs's):
/// a note the send never called goes with it.
pub(super) struct OnItsWayGuard(());

impl OnItsWayGuard {
    pub(super) fn set(note: OnItsWayNote) -> Self {
        ON_ITS_WAY_NOTE.with(|slot| *slot.borrow_mut() = Some(note));
        Self(())
    }
}

impl Drop for OnItsWayGuard {
    fn drop(&mut self) {
        let unused = ON_ITS_WAY_NOTE.with(|slot| slot.borrow_mut().take());
        drop(unused);
    }
}

/// This thread's send let the send lock go for its own message's dial
/// (`over_tor`: on the onion carrier): tell whoever asked, once.
fn tell_on_its_way(over_tor: bool) {
    let note = ON_ITS_WAY_NOTE.with(|slot| slot.borrow_mut().take());
    if let Some(note) = note {
        note(over_tor);
    }
}

/// [`tell_on_its_way`], as a send says it: for the tests of what the
/// terminal app does with the word (tui/workers.rs).
#[cfg(test)]
pub(super) fn tell_on_its_way_for_tests(over_tor: bool) {
    tell_on_its_way(over_tor);
}

thread_local! {
    /// This thread's send carries an attachment's offer the app engine made
    /// (`engine_bridge::send_offer_to_contact_noting`). Per thread, as a
    /// send runs on its caller's thread. No terminal command sets it.
    static ENGINE_OFFER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Holds, for one send of this thread, the app engine's word that the text
/// is an attachment's offer it made itself ([`send_text_allowed`]).
#[cfg_attr(not(feature = "engine"), allow(dead_code))]
pub(super) struct EngineOfferGuard(());

#[cfg_attr(not(feature = "engine"), allow(dead_code))]
impl EngineOfferGuard {
    pub(super) fn set() -> Self {
        ENGINE_OFFER.with(|flag| flag.set(true));
        Self(())
    }
}

impl Drop for EngineOfferGuard {
    fn drop(&mut self) {
        ENGINE_OFFER.with(|flag| flag.set(false));
    }
}

thread_local! {
    /// This thread's send carries a profile picture's offer that
    /// `raven_core::attachment::picture::pass` made. Per thread, as a send
    /// runs on its caller's thread.
    static PICTURE_OFFER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Holds, for one send of this thread, the word that the text is a profile
/// picture's offer the picture pass made ([`send_text_allowed`]).
pub(super) struct PictureOfferGuard(());

impl PictureOfferGuard {
    pub(super) fn set() -> Self {
        PICTURE_OFFER.with(|flag| flag.set(true));
        Self(())
    }
}

impl Drop for PictureOfferGuard {
    fn drop(&mut self) {
        PICTURE_OFFER.with(|flag| flag.set(false));
    }
}

/// May a send carry `text`? Chat text never starts with a reserved prefix
/// (`chat_text_allowed`: typed or pasted, such text would be a frame on the
/// friend's side). Two exceptions, each only in its one byte form and only
/// while its guard is held for this thread's send: an attachment's offer of
/// a photo, a voice note or a file under [`EngineOfferGuard`] (only
/// `attachments.send` makes such text), and a profile picture's offer under
/// [`PictureOfferGuard`] (only the picture pass makes it). Neither guard
/// lets the other kind pass, and any other text under a reserved prefix is
/// refused always.
pub(crate) fn send_text_allowed(text: &str) -> bool {
    use raven_core::attachment::shown::{class, AttClass};
    if raven_core::app_channel::chat_text_allowed(text) {
        return true;
    }
    match class(text.as_bytes()) {
        AttClass::Offer(_) => ENGINE_OFFER.with(std::cell::Cell::get),
        AttClass::Profile { .. } => PICTURE_OFFER.with(std::cell::Cell::get),
        AttClass::Other => false,
    }
}

/// How long a send waits for raven-node's `ContactReach` (it answers from
/// memory); an older or busy one: the send probes as before.
const CONTACT_REACH_WAIT: Duration = Duration::from_millis(700);

/// How long the RLB1 probe may take when the message can wait anyway (a
/// confirmed session exists to queue it under, or the long message horizon
/// parks it): `raven send` then ends within about 10 s and raven-node's
/// outbox keeps trying. A first message that can do neither still waits for
/// the full dial.
const QUEUEABLE_PROBE_TIMEOUT: Duration = Duration::from_secs(7);
/// The IPC wait of every other dial (just above the daemon's 45 s dial cap).
const DIAL_IPC_TIMEOUT: Duration = Duration::from_secs(50);
/// Probe rounds a first message gets when the friend's computer answered
/// and closed the link ([`probe_again`]), and the pause between them.
const FIRST_MESSAGE_PROBES: usize = 3;
const FIRST_MESSAGE_PROBE_PAUSE: Duration = Duration::from_secs(1);

/// Whether a message with no session to queue it under (`first_message`: a
/// failed probe is NOT SENT, or it is parked) probes its routes again after
/// `errors`:
/// only when one of them shows that the friend's computer answered and then
/// closed the link (it refused us for now, as a contact book still held
/// while its key loads after a start or an unlock does, or the link closed
/// early). Nobody listening, no route, a silent address or a wrong identity
/// would only fail again (E1).
fn probe_again(first_message: bool, errors: &[String]) -> bool {
    use super::ext::{classify_cause, Cause};
    first_message
        && errors
            .iter()
            .any(|e| matches!(classify_cause(e), Cause::PeerRefused | Cause::ClosedEarly))
}

/// How long `raven send` waits for raven-node to accept an `OutboxKick`.
const OUTBOX_KICK_TIMEOUT: Duration = Duration::from_secs(2);
/// How long `raven send` waits for raven-node's learned probe order
/// (`LearningPlan`, Phase 6a); past it, today's order.
const LEARNING_PLAN_TIMEOUT: Duration = Duration::from_secs(2);

/// Refusal while the Internet carrier is closed (on in release builds since
/// 2026-10; a debug build closes it with `RAVEN_LAB_TEST_A=0`). Shared with
/// ext.rs, which refuses with it before it would start a daemon.
pub const INTERNET_DIRECT_HOLD: &str =
    "INTERNET_DIRECT_HOLD: Internet direct is closed in this process (a debug build with \
     RAVEN_LAB_TEST_A=0 or RAVEN_LAB_NEARBY_ONLY=1, or a security notice); release builds have \
     it on (INTERNET_DIRECT_PRODUCTION_ENABLED=true)";

/// Carrier for one indexed send. `Internet` and `P2p` are lab-only (not WAN
/// Proven).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialCarrier {
    Lan,
    Internet,
    /// The libp2p carrier (P3): the dial is a p2p dial string such as
    /// `/p2p/<PeerId>` (raven-node dials the contact's addresses).
    P2p,
    /// Bluetooth nearby (Phase 5, RNL1): the dial is the contact's nearby
    /// route, `nearby:<64 hex>` (a name, never an address; raven-node
    /// finds the contact in radio range).
    Nearby,
    /// The Tor onion carrier (lab, RAVEN_ONION_CARRIER_V1): the dial is the
    /// contact's onion route, `onion:<64 hex>` (its onion key; raven-node's
    /// Tor helper turns it into an address).
    Onion,
}

impl DialCarrier {
    pub(crate) fn label(self) -> &'static str {
        self.outbox().label()
    }

    /// The same carrier in the shared outbox / route policy.
    pub(crate) fn outbox(self) -> OutboxCarrier {
        match self {
            Self::Lan => OutboxCarrier::Lan,
            Self::Internet => OutboxCarrier::Internet,
            Self::P2p => OutboxCarrier::P2p,
            Self::Nearby => OutboxCarrier::Nearby,
            Self::Onion => OutboxCarrier::Onion,
        }
    }

    /// Is `dial` a dial string this carrier can use (never the "local
    /// listen" placeholder)?
    pub(crate) fn plausible(self, dial: &str) -> bool {
        raven_core::outbox::plausible_route(&raven_core::OutboxRoute {
            carrier: self.outbox(),
            dial: dial.to_string(),
        })
    }

    /// This carrier's gate refusal, when its gate is closed.
    pub(crate) fn hold(self) -> Option<&'static str> {
        match self {
            Self::Lan => None,
            Self::Internet if !raven_core::internet_direct_live_enabled() => {
                Some(INTERNET_DIRECT_HOLD)
            }
            Self::P2p if !raven_core::p2p_live_enabled() => Some(raven_core::P2P_HOLD),
            Self::Nearby if !raven_core::nearby_live_enabled() => Some(raven_core::NEARBY_HOLD),
            Self::Onion if !raven_core::onion_live_enabled() => Some(raven_core::ONION_HOLD),
            _ => None,
        }
    }
}

/// Refusal for an Internet or p2p send to a contact that is not verified
/// (owner decision 2026-10-08: delivery beyond the LAN only for pinned
/// contacts). Nothing was dialled. `carrier`: `Internet` or `p2p`.
pub(crate) fn unverified_carrier_text(
    who: &str,
    carrier: &str,
    verify_cmd: &str,
    pin_cmd: &str,
) -> String {
    format!(
        "NOT SENT: {who} is not verified: {carrier} delivery needs the fingerprint checked \
         first. Compare it with {who} by phone or in person (run: {verify_cmd}), then pin it: \
         {pin_cmd}. Nothing was dialled. ({CONTACT_NOT_VERIFIED})"
    )
}

/// The word for `carrier` in user sentences.
pub(crate) fn carrier_word(carrier: DialCarrier) -> &'static str {
    match carrier {
        DialCarrier::Lan => "LAN",
        DialCarrier::Internet => "Internet",
        DialCarrier::P2p => "p2p",
        DialCarrier::Nearby => "nearby",
        DialCarrier::Onion => "Tor",
    }
}

/// What a send says it dials: the route's address, or for a nearby route
/// (a contact's key, not an address) `Bluetooth nearby`. Safe for the
/// terminal.
pub(crate) fn dial_shown(route: &DialRoute) -> String {
    match route.carrier {
        DialCarrier::Nearby => "Bluetooth nearby".into(),
        DialCarrier::Onion => "Tor".into(),
        _ => sanitize_terminal_line(&route.dial),
    }
}

/// The address a send's texts name for `route` (`SendCtx::dial`): none for
/// a nearby route, which has no address.
pub(crate) fn ctx_dial(route: &DialRoute) -> String {
    match route.carrier {
        DialCarrier::Nearby | DialCarrier::Onion => String::new(),
        _ => route.dial.trim().to_string(),
    }
}

/// What an older raven-node (`IPC_FRAME`) means for a nearby dial.
pub(crate) const NEARBY_TOO_OLD: &str = "raven-node is too old for nearby: update it";

/// What an older raven-node (`IPC_FRAME`) means for a Tor dial.
pub(crate) const ONION_TOO_OLD: &str = "raven-node is too old for Tor: update it";

/// The IPC wait of a Tor dial: raven-node's own (75 s) and a little more.
const ONION_IPC_TIMEOUT: Duration = Duration::from_secs(85);

/// How long ash waits for raven-node's answer to a dial asked to take
/// `timeout`: a Tor dial has Tor's waits (a first circuit takes 10-30 s);
/// the probe of a send that can queue (shorter than a dial, no frame) has
/// the send's Tor budget instead ([`ONION_SEND_BUDGET`]; E2 r40: a friend
/// that was offline cost 75 s per message; the outbox keeps Tor's full
/// wait).
fn ipc_dial_wait(carrier: DialCarrier, timeout: Duration, frameless: bool) -> Duration {
    match carrier {
        DialCarrier::Onion if timeout < DIAL_IPC_TIMEOUT && frameless => {
            timeout.max(ONION_SEND_BUDGET)
        }
        DialCarrier::Onion => timeout.max(ONION_IPC_TIMEOUT),
        _ => timeout,
    }
}

/// How long a send that can queue its message waits for Tor's check (E2
/// r40: a first Tor connect takes 6-12 s in the field, and a friend that
/// was offline cost 75 s per message). Past it the message is queued and
/// raven-node's outbox tries Tor first, with Tor's full wait.
///
/// 25 s until 2026-11-16. In that day's rounds a first Tor connection
/// after a start of the iPhone app took 7 s to over 30 s. Of 23 checks
/// that got no answer on two iPhones, 11 were cut at 25 s: the message
/// showed Waiting, and for 5 of the 8 that could be followed raven-node's
/// outbox delivered it within 12 s, on the connection Tor had gone on
/// building. The other 12 were Tor's own "unreachable", after 7 to 19 s:
/// a friend who is away is still told long before this wait ends. So the
/// wait covers a slow first connection, and stays under the 44 s the Tor
/// helper gives one connect.
pub(crate) const ONION_SEND_BUDGET: Duration = Duration::from_secs(40);

fn ensure_local_device_cert(
    data_dir: &Path,
    id: &Identity,
) -> Result<(DeviceCertificate, DeviceRegistry), String> {
    ensure_local_device_certificate(data_dir, id, DEVICE_ID)
}

/// Lab-only cert import write. Runs under raven-core's shared peer-cache lock
/// (which also recovers any staged cert+prekey commit first) and refuses to
/// rewrite a cache it cannot parse instead of silently dropping trusted certs.
fn cache_peer_cert(
    data_dir: &Path,
    peer_pub: &[u8; 32],
    cert: &DeviceCertificate,
) -> Result<(), String> {
    use raven_core::at_rest::{self, Kind};
    raven_core::with_prekey_store_lock(data_dir, || {
        let path = data_dir.join(PEER_CERT_CACHE);
        // Sealed (RMS1) in a sealed profile (privacy pack PP.5).
        let mut map: HashMap<String, DeviceCertificate> =
            match at_rest::load_bytes(data_dir, &path, Kind::PeerDeviceCerts) {
                Ok(Some(raw)) => serde_json::from_slice(&raw)
                    .map_err(|e| format!("peer cert cache corrupt — refusing overwrite: {e}"))?,
                Ok(None) => HashMap::new(),
                Err(e) if e.is_unavailable() => return Err(format!("peer cert cache read: {e}")),
                Err(e) => return Err(format!("peer cert cache corrupt — refusing overwrite: {e}")),
            };
        map.insert(hex::encode(peer_pub), cert.clone());
        if map.len() > MAX_PEER_CERT_CACHE_KEYS {
            return Err(format!(
                "peer cert cache full ({MAX_PEER_CERT_CACHE_KEYS} keys) — refusing lab import"
            ));
        }
        let out = serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?;
        // The shared peer-cache lock is held: the file's writer lock.
        at_rest::write_held(data_dir, &path, Kind::PeerDeviceCerts, out.as_bytes())
            .map_err(|e| e.to_string())
    })
}

fn ipc_carrier_dial(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    ipc_carrier_dial_within(
        data_dir,
        carrier,
        dial,
        expected_pub_hex,
        frames,
        DIAL_IPC_TIMEOUT,
    )
}

/// [`ipc_carrier_dial`] that waits at most `timeout` for the daemon's answer.
/// Only for frame-less probes when shorter than the daemon's own dial cap: the
/// daemon may still finish such a dial, which sends nothing.
fn ipc_carrier_dial_within(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
    timeout: Duration,
) -> Result<Vec<Vec<u8>>, String> {
    ipc_carrier_dial_reply_within(data_dir, carrier, dial, expected_pub_hex, frames, timeout)
        .map(|r| r.frames)
}

/// A daemon dial's replies and how the link travelled (p2p: from the daemon,
/// absent from an older one; LAN and Internet direct are always direct).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DialReply {
    pub frames: Vec<Vec<u8>>,
    pub path: Option<DeliveryPath>,
}

/// [`ipc_carrier_dial_within`] with the reply's path ([`DialReply`]).
fn ipc_carrier_dial_reply_within(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
    timeout: Duration,
) -> Result<DialReply, String> {
    let req = dial_request(data_dir, carrier, dial, expected_pub_hex, frames)?;
    let wait = ipc_dial_wait(carrier, timeout, frames.is_empty());
    ipc_dial_answer(data_dir, carrier, dial, &req, wait, frames.is_empty())
}

/// The IPC dial request for raven-node, or why there is none (no IPC on this
/// computer, a route that is not one).
fn dial_request(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
) -> Result<IpcRequest, String> {
    use base64::Engine;
    let ep = ipc_endpoint(data_dir);
    if !ep.transport_available() {
        return Err("ipc_transport_missing".into());
    }
    if dial.trim().is_empty()
        || dial.eq_ignore_ascii_case("local-listen")
        || dial.eq_ignore_ascii_case("local")
        || (matches!(
            carrier,
            DialCarrier::P2p | DialCarrier::Nearby | DialCarrier::Onion
        ) && !carrier.plausible(dial))
    {
        return Err(format!(
            "valid {} {} required (LocalListenQueue is disabled)",
            carrier.label(),
            match carrier {
                DialCarrier::P2p => "/p2p/<PeerId> address",
                DialCarrier::Nearby => "nearby:<contact key> route",
                DialCarrier::Onion => "onion:<onion key> route",
                _ => "host:port",
            }
        ));
    }
    let frames_b64 = frames
        .iter()
        .map(|f| base64::engine::general_purpose::STANDARD.encode(f))
        .collect();
    Ok(match carrier {
        DialCarrier::Lan => IpcRequest::LanDial {
            v: IPC_VERSION,
            lan_dial: dial.to_string(),
            expected_pub_hex: expected_pub_hex.to_string(),
            frames_b64,
        },
        DialCarrier::Internet => IpcRequest::InternetDial {
            v: IPC_VERSION,
            internet_dial: dial.to_string(),
            expected_pub_hex: expected_pub_hex.to_string(),
            frames_b64,
        },
        DialCarrier::P2p => IpcRequest::P2pDial {
            v: IPC_VERSION,
            multiaddr: dial.to_string(),
            expected_pub_hex: expected_pub_hex.to_string(),
            frames_b64,
        },
        DialCarrier::Nearby => IpcRequest::NearbyDial {
            v: IPC_VERSION,
            nearby_dial: dial.to_string(),
            expected_pub_hex: expected_pub_hex.to_string(),
            frames_b64,
        },
        DialCarrier::Onion => IpcRequest::OnionDial {
            v: IPC_VERSION,
            onion_dial: dial.to_string(),
            expected_pub_hex: expected_pub_hex.to_string(),
            frames_b64,
        },
    })
}

/// [`ipc_carrier_dial_reply_within`]'s request `req`, answered within
/// `timeout` (the IPC wait itself: [`ipc_dial_wait`] or what is left of
/// it); `probe`: a frame-less check, whose cut-short wait says so.
fn ipc_dial_answer(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    req: &IpcRequest,
    timeout: Duration,
    probe: bool,
) -> Result<DialReply, String> {
    // Retry only the connect (daemon just auto-started / restarting); a request
    // that was written is never replayed.
    let answer = super::ipc_client::ipc_request_retrying_connect(data_dir, req, timeout);
    if timeout < DIAL_IPC_TIMEOUT && probe {
        if let Err(e) = &answer {
            if super::ipc_client::error_means_no_answer(e) {
                return Err(format!(
                    "{} {}: no answer within {}s (the probe was cut short; nothing was sent)",
                    carrier.label(),
                    dial_shown(&DialRoute {
                        carrier,
                        dial: dial.to_string()
                    }),
                    timeout.as_secs()
                ));
            }
        }
    }
    dial_reply(carrier, answer)
}

/// How old raven-node's last reason for a contact may be to explain a probe
/// that was cut short.
const LAST_CHECK_MAX_AGE_S: u64 = 600;

/// raven-node's last p2p reason why `peer_pub_hex` could not be reached (at
/// most [`LAST_CHECK_MAX_AGE_S`] old), marked with its age (`asof`). ash's
/// probe of a contact it can queue for ends after 7 s, before raven-node's
/// own dial does; this costs one `Status` (2 s at most), only then. A local
/// network reason (Phase 3, `lan_off`, `lan_no_answer`) says nothing about
/// a p2p probe and is left out.
fn last_check(data_dir: &Path, peer_pub_hex: &str) -> Option<raven_core::reach_diag::Diag> {
    let Ok(IpcResponse::Status { unreachable, .. }) = super::ipc_client::ipc_request_timeout(
        data_dir,
        &IpcRequest::status(),
        Duration::from_secs(2),
    ) else {
        return None;
    };
    let row = unreachable.iter().find(|r| {
        r.peer_pub_hex
            .trim()
            .eq_ignore_ascii_case(peer_pub_hex.trim())
            && r.age_s <= LAST_CHECK_MAX_AGE_S
    })?;
    let mut d = raven_core::reach_diag::Diag::find(&row.reason).filter(|d| !d.why.is_lan())?;
    d.asof_s = Some(row.age_s);
    Some(d)
}

/// The daemon's answer to a dial on `carrier`: the replies, decoded, and the
/// path. A p2p answer names it (`path`, absent from an older raven-node:
/// unknown); LAN and Internet direct links are always `direct`.
fn dial_reply(
    carrier: DialCarrier,
    answer: Result<IpcResponse, String>,
) -> Result<DialReply, String> {
    use base64::Engine;
    let decode = |frames_b64: &[String]| -> Result<Vec<Vec<u8>>, String> {
        frames_b64
            .iter()
            .map(|s| {
                base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()))
                    .map_err(|e| e.to_string())
            })
            .collect()
    };
    match answer {
        Ok(IpcResponse::LanDialResult { frames_b64, .. }) if carrier == DialCarrier::Lan => {
            Ok(DialReply {
                frames: decode(&frames_b64)?,
                path: Some(DeliveryPath::Direct),
            })
        }
        Ok(IpcResponse::InternetDialResult { frames_b64, .. })
            if carrier == DialCarrier::Internet =>
        {
            Ok(DialReply {
                frames: decode(&frames_b64)?,
                path: Some(DeliveryPath::Direct),
            })
        }
        Ok(IpcResponse::P2pDialResult {
            frames_b64, path, ..
        }) if carrier == DialCarrier::P2p => Ok(DialReply {
            frames: decode(&frames_b64)?,
            path: path.as_deref().and_then(DeliveryPath::parse),
        }),
        // A nearby link is one radio hop: always direct.
        Ok(IpcResponse::NearbyDialResult { frames_b64, .. }) if carrier == DialCarrier::Nearby => {
            Ok(DialReply {
                frames: decode(&frames_b64)?,
                path: Some(DeliveryPath::Direct),
            })
        }
        // Its path is Tor (the carrier says it).
        Ok(IpcResponse::OnionDialResult { frames_b64, .. }) if carrier == DialCarrier::Onion => {
            Ok(DialReply {
                frames: decode(&frames_b64)?,
                path: None,
            })
        }
        // An older raven-node does not know the request.
        Ok(IpcResponse::Error { code, .. })
            if carrier == DialCarrier::Nearby && code == "IPC_FRAME" =>
        {
            Err(NEARBY_TOO_OLD.into())
        }
        Ok(IpcResponse::Error { code, .. })
            if carrier == DialCarrier::Onion && code == "IPC_FRAME" =>
        {
            Err(ONION_TOO_OLD.into())
        }
        Ok(IpcResponse::Error { code, message, .. }) => Err(format!("ipc {code}: {message}")),
        Ok(other) => Err(format!("unexpected ipc: {other:?}")),
        Err(e) => Err(e),
    }
}

/// [`ipc_carrier_dial`], repeated while the peer's listener sheds load. A refusal
/// *during the handshake* means none of our frames reached the peer, so the dial
/// is safe to repeat; a burst of concurrent sends from one profile otherwise
/// overflowed the listener's small per-source handshake cap and read as an
/// unreachable peer or a failed dial.
fn ipc_carrier_dial_patient(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    ipc_carrier_dial_patient_within(
        data_dir,
        carrier,
        dial,
        expected_pub_hex,
        frames,
        DIAL_IPC_TIMEOUT,
    )
}

fn ipc_carrier_dial_patient_within(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
    timeout: Duration,
) -> Result<Vec<Vec<u8>>, String> {
    retry_while_peer_sheds_load(PROBE_ATTEMPTS, PROBE_BACKOFF, std::thread::sleep, || {
        ipc_carrier_dial_within(data_dir, carrier, dial, expected_pub_hex, frames, timeout)
    })
}

/// [`ipc_carrier_dial_patient`] with the reply's path: the message dial,
/// whose `status delivered` says how it travelled.
fn ipc_carrier_dial_reply_patient(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
) -> Result<DialReply, String> {
    retry_while_peer_sheds_load(PROBE_ATTEMPTS, PROBE_BACKOFF, std::thread::sleep, || {
        ipc_carrier_dial_reply_within(
            data_dir,
            carrier,
            dial,
            expected_pub_hex,
            frames,
            DIAL_IPC_TIMEOUT,
        )
    })
}

fn first_pair_response(frames: &[Vec<u8>]) -> Option<raven_core::PairResponse> {
    for packed in frames {
        if let PairInitOobClassify::PairResponse(wire) = classify_packed_envelope(packed) {
            if let Ok(response) = raven_core::pair_init::decode_response(&wire) {
                return Some(response);
            }
        }
    }
    None
}

/// Message ids of the app channel objects to `peer` (raven-node's worker owns
/// them). `None`: the app store cannot be read.
fn app_message_ids(
    data_dir: &Path,
    peer: &[u8; 32],
) -> Option<std::collections::HashSet<[u8; 16]>> {
    use raven_core::app_store::{app_store_path, AppStore, MetadataOnly};
    if !app_store_path(data_dir).exists() {
        return Some(std::collections::HashSet::new());
    }
    AppStore::open(data_dir, &MetadataOnly)
        .and_then(|s| s.message_ids_for_device(peer))
        .ok()
}

/// An earlier row this send must leave alone: an app object, or (when the
/// app store cannot be read) any row without a staged chat body.
fn worker_owned(
    data_dir: &Path,
    app_rows: &Option<std::collections::HashSet<[u8; 16]>>,
    message_id: &[u8; 16],
) -> bool {
    match app_rows {
        Some(rows) => rows.contains(message_id),
        None => raven_core::load_staged_outbound_body(data_dir, message_id)
            .ok()
            .flatten()
            .is_none(),
    }
}

pub fn ensure_lab_local_material(data_dir: &Path, id: &Identity) -> Result<(), String> {
    let (_cert, _reg) = ensure_local_device_cert(data_dir, id)?;
    raven_core::ensure_local_prekey(data_dir, id)
}

/// One way to dial a peer for one send: a carrier and its `host:port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialRoute {
    pub carrier: DialCarrier,
    pub dial: String,
}

/// Session reset state of one `ash send` (lost-state recovery §11).
#[derive(Debug, Default)]
struct SendReset {
    enabled: bool,
    /// At most one SESSION_QUERY per send.
    queried: bool,
    /// A query retired a session: run the reset step and send again, once.
    restart: bool,
    /// The new message itself was refused and is re-sealed by that step: it is
    /// reported as the new message, and not sealed a second time.
    own_mid: Option<[u8; 16]>,
}

/// The dial carrier for a route's carrier.
fn dial_carrier_of(carrier: OutboxCarrier) -> DialCarrier {
    match carrier {
        OutboxCarrier::Lan => DialCarrier::Lan,
        OutboxCarrier::Internet => DialCarrier::Internet,
        OutboxCarrier::P2p => DialCarrier::P2p,
        OutboxCarrier::Nearby => DialCarrier::Nearby,
        OutboxCarrier::Onion => DialCarrier::Onion,
    }
}

/// `ash send`'s side of a reset step: the send lock is already held for the
/// whole send, so store work runs inline; dials go through raven-node.
struct AshIo<'a> {
    data_dir: &'a Path,
    peer_pub_hex: &'a str,
}

impl ResetIo for AshIo<'_> {
    fn locked(
        &mut self,
        f: &mut dyn FnMut(&mut IndexedSessionStore) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut store =
            IndexedSessionStore::open(self.data_dir).map_err(|e| e.redacted_display())?;
        f(&mut store)
    }

    fn dial(&mut self, route: &OutboxRoute, frames: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String> {
        ipc_carrier_dial_patient(
            self.data_dir,
            dial_carrier_of(route.carrier),
            &route.dial,
            self.peer_pub_hex,
            frames,
        )
    }
}

/// One reset step for `peer` over this send's route, and what it printed.
fn run_reset_and_report(
    data_dir: &Path,
    id: &Identity,
    peer: &[u8; 32],
    route: &DialRoute,
    peer_pub_hex: &str,
    ctx: &SendCtx,
    // Rows of this send itself (its own message): not "earlier" messages.
    own_rows: usize,
) -> Option<ResetStep> {
    let routes = [OutboxRoute {
        carrier: route.carrier.outbox(),
        dial: route.dial.trim().to_string(),
    }];
    let env = ResetEnv {
        data_dir,
        identity: id,
        peer: *peer,
        routes: &routes,
        user_confirmed: false,
        now_ms: now_ms(),
    };
    let mut io = AshIo {
        data_dir,
        peer_pub_hex,
    };
    let step = run_reset_step(&env, &mut io).ok()?;
    match &step {
        ResetStep::Resealed(report) => {
            // Parked ones (the long message horizon) are sealed into the new
            // session by this send right after, ahead of its own message.
            ctx.say_peer_reset(
                report.resealed.len() + report.parked.len(),
                ResetWhy::of(data_dir, peer),
            );
            // Reported here: not again as a background note.
            if let Ok(mut store) = IndexedSessionStore::open(data_dir) {
                let _ = store.take_unnotified_reseals(peer);
            }
        }
        ResetStep::Held { code, rows } => {
            let today = IndexedSessionStore::open(data_dir)
                .ok()
                .and_then(|s| {
                    s.reset_rounds_since(peer, now_ms().saturating_sub(24 * 3_600_000))
                        .ok()
                })
                .unwrap_or(0);
            ctx.say_reset_held(
                code,
                rows.saturating_sub(own_rows),
                today,
                ResetWhy::of(data_dir, peer),
            );
        }
        ResetStep::Nothing | ResetStep::Unreachable(_) => {}
    }
    Some(step)
}

/// The pre-pass after the probe (gate on, send lock held): a renewed
/// certificate retires the sessions bound to the old one (E2), background
/// re-seals are reported once, and retired rows are re-sealed when possible.
/// Returns whether a renewed certificate retired any session.
fn reset_prepass(
    data_dir: &Path,
    id: &Identity,
    peer_bundle: &raven_core::LanBundle,
    route: &DialRoute,
    peer_pub_hex: &str,
    ctx: &SendCtx,
) -> bool {
    let peer = peer_bundle.cert.device_ed_pub;
    let mut renewed = false;
    if let Ok(mut store) = IndexedSessionStore::open(data_dir) {
        renewed = note_presented_cert(data_dir, &mut store, &peer, &peer_bundle.cert, now_ms())
            .is_ok_and(|n| n > 0);
        if let Ok((n, at)) = store.take_unnotified_reseals(&peer) {
            let replaced = n > 0
                && store
                    .contact_replaced_retired_session(&peer, now_ms())
                    .unwrap_or(false);
            let why = if replaced {
                ResetWhy::Replaced
            } else {
                ResetWhy::Lost
            };
            ctx.say_unnotified_reseals(n, at, why);
        }
    }
    let _ = run_reset_and_report(data_dir, id, &peer, route, peer_pub_hex, ctx, 0);
    renewed
}

/// SESSION_QUERY for `queried` (bytes the peer just refused), alone in its own
/// dial over the same carrier and route. True when the answer retired its
/// session.
#[allow(clippy::too_many_arguments)]
fn query_retires_session(
    data_dir: &Path,
    id: &Identity,
    local_device: &[u8; 32],
    peer: &[u8; 32],
    carrier: DialCarrier,
    dial: &str,
    peer_pub_hex: &str,
    store: &mut IndexedSessionStore,
    queried: &[u8],
) -> bool {
    let Ok(frame) = session_query_frame(id, peer, queried, now_ms()) else {
        return false;
    };
    let replies = ipc_carrier_dial_patient(data_dir, carrier, dial, peer_pub_hex, &[frame])
        .unwrap_or_default();
    matches!(
        apply_query_replies(store, local_device, peer, queried, &replies, now_ms()),
        Ok(QueryOutcome::Retired { .. })
    )
}

/// `raven outbox resend --contact X` (design §11.5): the user confirmed the
/// contact reinstalled or restored RAVEN. Held rows are re-sealed into a new
/// session, over the contact's own routes, and handed to raven-node.
pub(crate) fn resend_after_reset(
    data_dir: &Path,
    peer: &[u8; 32],
    who: &str,
) -> Result<(), String> {
    if !session_reset_live_enabled() {
        return Err("raven outbox resend: not available in this build".into());
    }
    let id = raven_core::load_identity_required(data_dir).map_err(|e| e.to_string())?;
    let mut contact = match raven_core::outbox::contact_admission(data_dir, peer) {
        raven_core::outbox::ContactAdmission::Allowed(c) => c,
        _ => return Err(format!("{who} is not a current, unblocked contact")),
    };
    // `raven lan verified-only on` (Phase 3 P3.C2): no LAN route for an
    // unverified contact here either.
    contact.lan_verified_only = raven_core::node_policy::lan_verified_only(data_dir);
    let gates = raven_core::outbox::CarrierGates {
        lan: raven_core::lan_usable_now(),
        internet: raven_core::internet_direct_live_enabled(),
        p2p: raven_core::p2p_live_enabled(),
        nearby: raven_core::nearby_live_enabled(),
        onion: false,
    };
    let routes: Vec<OutboxRoute> = raven_core::outbox::plan_object_routes(
        Some(&raven_core::outbox::ObjectRoutes {
            peer_pub_hex: hex::encode(peer),
            choice: CarrierChoice::Auto,
            routes: Vec::new(),
            expires_at_ms: u64::MAX,
            unsent: false,
            written: false,
            custodians_held: Vec::new(),
            custody_forwarded: false,
            custody: false,
        }),
        &contact,
        gates,
    )
    .routes
    .into_iter()
    .filter(|r| r.carrier.confidential_to_endpoint())
    // An unverified contact is reached only on the local network, here too.
    .filter_map(|r| {
        raven_core::outbox::localize_lan_route(
            &r,
            contact.localize_pinned(&r),
            raven_core::outbox::LOCALIZE_RESOLVE_TIMEOUT,
        )
        .ok()
    })
    .collect();
    let _lock = acquire_send_lock(data_dir, peer)?;
    IndexedSessionStore::open(data_dir)
        .and_then(|mut store| store.confirm_peer_reset(peer, now_ms()))
        .map_err(|e| e.redacted_display())?;
    let env = ResetEnv {
        data_dir,
        identity: &id,
        peer: *peer,
        routes: &routes,
        user_confirmed: true,
        now_ms: now_ms(),
    };
    let peer_hex = hex::encode(peer);
    let mut io = AshIo {
        data_dir,
        peer_pub_hex: &peer_hex,
    };
    let step = run_reset_step(&env, &mut io)?;
    let _ = outbox_kick(data_dir, Some(peer));
    match step {
        ResetStep::Resealed(report) => {
            if let Ok(mut store) = IndexedSessionStore::open(data_dir) {
                let _ = store.take_unnotified_reseals(peer);
            }
            println!(
                "{} message(s) to {who} were sealed again and handed to raven-node.",
                report.resealed.len()
            );
            if !report.parked.is_empty() {
                // The long message horizon: raven-node's next attempt seals
                // them into the new session.
                println!(
                    "{} more message(s) to {who} ran out of time under the old connection; \
                     raven-node sends them under the new one.",
                    report.parked.len()
                );
            }
            Ok(())
        }
        ResetStep::Nothing => {
            println!("Nothing to send again: no message to {who} is on hold.");
            Ok(())
        }
        ResetStep::Held { code, rows } => Err(format!(
            "{rows} message(s) to {who} are still on hold (technical: {code})"
        )),
        ResetStep::Unreachable(detail) => Err(format!(
            "{who} could not be reached to set up a new secure connection; the messages stay \
             on hold and you can run this again later (technical: {})",
            sanitize_terminal_line(&detail)
        )),
    }
}

/// After a restart, what the user's own (re-sealed) message is: delivered
/// (Ok), or queued for raven-node, whatever went wrong with other rows.
fn own_message_outcome(
    data_dir: &Path,
    peer: &[u8; 32],
    mid: &[u8; 16],
    error: &str,
    text: &str,
    ctx: &SendCtx,
    handoff: &OutboxHandoff<'_>,
) -> Result<(), String> {
    let Ok(store) = IndexedSessionStore::open(data_dir) else {
        return Err(error.to_string());
    };
    let copies = store
        .message_copies_for_recipient(peer, mid)
        .unwrap_or_default();
    if copies.iter().any(|c| {
        matches!(
            c.delivery_state,
            Some(
                raven_core::indexed_session_store::EndpointDeliveryState::Delivered
                    | raven_core::indexed_session_store::EndpointDeliveryState::Read
            )
        )
    }) {
        return Ok(());
    }
    if error.starts_with(super::ext::QUEUED_PREFIX)
        || error.starts_with(super::ext::UNCONFIRMED_PREFIX)
    {
        return Err(error.to_string());
    }
    let live = copies.iter().find(|c| !c.retired && c.has_outbox_row);
    let expires = live
        .and_then(|c| c.object_digest)
        .and_then(|d| {
            store
                .outbound_by_digest_for_recipient(&d, peer)
                .ok()
                .flatten()
        })
        .map(|(row, _)| envelope_expiry(&row.immutable_envelope_bytes))
        .unwrap_or_else(|| now_ms() + 24 * 3_600_000);
    Err(queued_text(
        ctx,
        &format!(
            "{}; mid={}…",
            raven_core::session_reset::code::PEER_RESET,
            hex::encode(&mid[..4])
        ),
        &quoted_preview(text),
        &handoff.note_own(mid, expires),
    ))
}

/// Is `route` a local-network route (a session set up over it may receive
/// re-sealed messages automatically)?
/// Only an IP literal counts: a host name would need a second resolution,
/// which may differ from the address raven-node actually dialled, and costs
/// time under the send lock.
fn local_network_route(route: &DialRoute) -> bool {
    route.carrier == DialCarrier::Lan
        && route
            .dial
            .trim()
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|addr| raven_core::outbox::is_local_network_ip(addr.ip()))
}

/// PairInit + indexed send over one-connection LanDial or InternetDial, on a
/// named carrier. `ctx` names the recipient for every line this prints (see
/// `ext::SendCtx`): success lines go to stdout, and every `Err` is already the
/// user's sentence (queued / not sent / unconfirmed). Production sends go
/// through [`run_pair_init_and_send_routes`]; this single-route form is kept
/// for the tests (Unix-only ones).
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
pub fn run_pair_init_and_send_on(
    data_dir: &Path,
    id: &Identity,
    peer: &str,
    peer_pub_hex: &str,
    text: &str,
    carrier: DialCarrier,
    ctx: &SendCtx,
) -> Result<(), String> {
    let route = DialRoute {
        carrier,
        dial: peer.to_string(),
    };
    run_pair_init_and_send_routes(
        data_dir,
        id,
        &[route],
        &ProbePlan::in_order(1),
        peer_pub_hex,
        text,
        ctx,
    )
    .map(|_| ())
}

/// [`run_pair_init_and_send_on`] over the first of `routes` (in order: LAN,
/// then Internet) whose RLB1 probe answers, and returns the route it used
/// (as given: a LAN name the race resolved, [`ProbePlan::resolving_in_race`],
/// is dialled at its resolved address but returned as the name).
/// `probe_plan` may put the contact's remembered route first
/// (`raven_core::route_memory`, lab only) and learns from the probes; a
/// route whose error it already knows ([`ProbePlan::with_unresolved`]) is
/// not probed and fails with that error.
///
/// Only the probe moves on to the next route. It carries no message frame and
/// stages nothing, so trying another route can never send or queue a second
/// copy. Everything stateful (pairing, the retry of an earlier queued message,
/// staging and dialing this one) runs once, on the chosen route. When no route
/// answers, the send behaves exactly like a single-route send on the first
/// route (queued for retry if a confirmed session exists, else NOT SENT).
/// A frame-less RLB1 probe of route `i` (its known error, or raven-node's
/// dial), owned so it can run on its own thread ([`probe_round`]).
type Prober<B> = std::sync::Arc<dyn Fn(usize) -> Result<B, String> + Send + Sync>;

/// [`Prober`] of `routes` for [`run_pair_init_and_send_routes`]: the route
/// it dialled (a LAN name the race resolves is dialled at its resolved
/// address, [`race_localized`]) and the friend's offer.
fn route_prober(
    data_dir: &Path,
    routes: &[DialRoute],
    known: &ProbePlan,
    peer_pub_hex: &str,
    probe_timeout: Duration,
) -> Prober<(DialRoute, raven_core::LanBundle)> {
    let data_dir = data_dir.to_path_buf();
    let routes = routes.to_vec();
    let peer_pub_hex = peer_pub_hex.to_string();
    let known_errors: Vec<Option<String>> = (0..routes.len())
        .map(|i| known.known_error(i).map(str::to_string))
        .collect();
    let in_race: Vec<bool> = (0..routes.len())
        .map(|i| known.resolves_in_race(i))
        .collect();
    let known = known_errors;
    std::sync::Arc::new(move |i: usize| {
        // F1: an unverified contact's name that does not resolve now.
        // Nothing to ask raven-node: it fails as a name not found, and the
        // unreachable path queues or refuses as for any route.
        if let Some(e) = known.get(i).cloned().flatten() {
            return Err(e);
        }
        let route = routes.get(i).ok_or("no such route")?;
        // N3: a card's LAN name, resolved here and not before the race.
        let resolved;
        let route = if in_race.get(i).copied().unwrap_or(false) {
            resolved = race_localized(route, raven_core::outbox::system_lookup)?;
            &resolved
        } else {
            route
        };
        let check = |wait: Duration| {
            let req = dial_request(&data_dir, route.carrier, &route.dial, &peer_pub_hex, &[])?;
            retry_while_peer_sheds_load(PROBE_ATTEMPTS, PROBE_BACKOFF, std::thread::sleep, || {
                ipc_dial_answer(&data_dir, route.carrier, &route.dial, &req, wait, true)
            })
            .map(|r| r.frames)
        };
        let wait = ipc_dial_wait(route.carrier, probe_timeout, true);
        let checked = if route.carrier == DialCarrier::Onion {
            let peer = parse_pub_hex(&peer_pub_hex).unwrap_or_default();
            onion_check_again(wait, ONION_CHECK_AGAIN_WITHIN, check, &mut |l| {
                send_note(&peer, &l)
            })
        } else {
            check(wait)
        };
        checked.and_then(|replies| {
            replies
                .iter()
                .find_map(|f| parse_peer_offer(f).ok())
                .map(|offer| (route.clone(), offer))
                .ok_or_else(|| "peer did not return an RLB1 bundle".to_string())
        })
    })
}

/// N3 (security and speed report 2026-11-05): a card's LAN name `route` as
/// the race dials it. Resolved by `lookup` within
/// [`raven_core::outbox::LOCALIZE_RACE_TIMEOUT`] under the local-network
/// rule a card's LAN address keeps, and dialled at the resolved address
/// (the probe, then the message: a later lookup cannot point it
/// elsewhere). A name that does not answer in time fails this route alone,
/// in raven-node's words for a name it cannot resolve; an address off the
/// local network is never dialled.
fn race_localized(
    route: &DialRoute,
    lookup: raven_core::outbox::Lookup,
) -> Result<DialRoute, String> {
    let planned = OutboxRoute {
        carrier: route.carrier.outbox(),
        dial: route.dial.trim().to_string(),
    };
    match raven_core::outbox::localize_lan_route_by(
        &planned,
        false,
        raven_core::outbox::LOCALIZE_RACE_TIMEOUT,
        lookup,
    ) {
        Ok(local) => Ok(DialRoute {
            carrier: route.carrier,
            dial: local.dial,
        }),
        Err(raven_core::outbox::RouteRefusal::Unresolved(e)) => {
            Err(super::ext::cannot_resolve_text(&planned.dial, &e))
        }
        Err(why) => Err(super::ext::card_lan_left_out(&why)),
    }
}

/// A send's Tor check that Tor answered "unreachable" this fast gets one
/// more try within the send's Tor wait (field test E3 round 2: a check
/// ended after 5.2 s, both of the Tor helper's connects having failed at
/// once, and the message was queued with 20 s of the send's 25 s Tor wait
/// left; raven-node's outbox reached the friend over Tor seconds later).
const ONION_CHECK_AGAIN_WITHIN: Duration = Duration::from_secs(12);
/// The least of the send's Tor wait a second check needs (a rendezvous over
/// a fresh descriptor takes several seconds).
const ONION_CHECK_AGAIN_MIN_LEFT: Duration = Duration::from_secs(10);

/// A Tor check (`check(wait)`: raven-node's frame-less dial, answered
/// within `wait`) that failed within `again_within` with Tor's
/// "unreachable" is made once more with what is left of `wait`. Any other
/// failure (a refusal, Tor not ready on this computer, the wait cut short)
/// is final; so is one with less than [`ONION_CHECK_AGAIN_MIN_LEFT`] left.
fn onion_check_again<T>(
    wait: Duration,
    again_within: Duration,
    mut check: impl FnMut(Duration) -> Result<T, String>,
    note: &mut dyn FnMut(String),
) -> Result<T, String> {
    let started = Instant::now();
    match check(wait) {
        Err(e) if tor_missed(&e) && started.elapsed() < again_within => {
            let left = wait.saturating_sub(started.elapsed());
            if left < ONION_CHECK_AGAIN_MIN_LEFT {
                return Err(e);
            }
            if super::ext::verbose() {
                eprintln!(
                    "{C_DIM}Tor did not reach them at the first try ({:.1} s); trying once \
                     more{C_RESET}",
                    started.elapsed().as_secs_f64()
                );
            }
            note(format!(
                "Tor check: second try after {:.1} s",
                started.elapsed().as_secs_f64()
            ));
            check(left)
        }
        other => other,
    }
}

/// Tor said the friend's onion service could not be reached (not a
/// refusal, not Tor missing here, not a send's own short wait).
fn tor_missed(e: &str) -> bool {
    e.contains("ONION_UNREACHABLE") && !e.starts_with(TOR_BUSY) && !is_peer_refusal(e)
}

/// How long each direct route of a send's race waits after the one before
/// it in plan order (happy eyeballs), unless that one failed sooner.
const DIRECT_STAGGER: Duration = Duration::from_millis(300);

/// The same while the plan's first route is the one that carried the last
/// message on this network (route memory or learning): it gets the head
/// start Tor gets, so a route that just worked is not raced for nothing.
const REMEMBERED_STAGGER: Duration = raven_core::onion::ONION_HEAD_START;

/// One finished probe of a [`probe_round`]: the route index, its answer,
/// and when it finished (since the round began).
type Probed<B> = (usize, Result<B, String>, Duration);

/// What a [`probe_round`] did: the finished probes in the order they
/// finished (an answer last), and the routes whose probe had started but
/// not finished when the round ended (another answered first).
struct RoundOutcome<B> {
    done: Vec<Probed<B>>,
    running: Vec<usize>,
    /// When each probe that started did (since the round began).
    started: Vec<(usize, Duration)>,
}

impl<B> RoundOutcome<B> {
    /// When route `i`'s probe started, since the round began.
    fn started_at(&self, i: usize) -> Duration {
        self.started
            .iter()
            .find(|(j, _)| *j == i)
            .map_or(Duration::ZERO, |(_, at)| *at)
    }
}

/// A verbose race line (E2 r38: the lines said when each route ended, not
/// when it started): "p2p_dial /p2p/... started +0.3 s, did not answer
/// (4.6 s)".
fn race_line(route: &DialRoute, started: Duration, what: &str, ended: Duration) -> String {
    format!(
        "{} {} started +{:.1} s, {what} ({:.1} s)",
        route.carrier.label(),
        dial_shown(route),
        started.as_secs_f64(),
        ended.as_secs_f64()
    )
}

/// One round of probes over `order` (route indices, plan order), the
/// finished ones in the order they finished; the round ends at the first
/// that answers (`Ok`, last). Every route races (E2 r9 #1: the direct ones
/// were probed one after the other, so a stale LAN address and a p2p dial
/// cost 5 s + 7 s before anything else): the direct routes start
/// `stagger` apart in plan order, each at once when every one before it
/// failed; Tor's (`onion`) after `head_start`, or at once when every direct
/// one failed (the outbox's race). A probe still running when another
/// answered is not waited for (it finishes on its own, frame-less: two at
/// once never send anything twice), and no new one starts.
fn probe_round<B: Send + 'static>(
    order: &[usize],
    onion: Option<usize>,
    head_start: Duration,
    stagger: Duration,
    probe: Prober<B>,
) -> RoundOutcome<B> {
    use std::sync::{Arc, Condvar, Mutex};
    struct Round<B> {
        done: Vec<Probed<B>>,
        started: Vec<(usize, Duration)>,
        answered: bool,
    }
    let tor = onion.filter(|t| order.contains(t));
    let direct: Vec<usize> = order.iter().copied().filter(|&i| Some(i) != tor).collect();
    let total = direct.len() + usize::from(tor.is_some());
    let t0 = std::time::Instant::now();
    let state = Arc::new((
        Mutex::new(Round::<B> {
            done: Vec::new(),
            started: Vec::new(),
            answered: false,
        }),
        Condvar::new(),
    ));
    // (route, its delay, the routes that must all have failed for it to go
    // at once).
    let mut slots: Vec<(usize, Duration, Vec<usize>)> = direct
        .iter()
        .enumerate()
        .map(|(k, &i)| {
            let delay = stagger.saturating_mul(u32::try_from(k).unwrap_or(u32::MAX));
            (i, delay, direct[..k].to_vec())
        })
        .collect();
    if let Some(t) = tor {
        let delay = if direct.is_empty() {
            Duration::ZERO
        } else {
            head_start
        };
        slots.push((t, delay, direct.clone()));
    }
    for (i, delay, before) in slots {
        let (state, probe) = (Arc::clone(&state), Arc::clone(&probe));
        std::thread::spawn(move || {
            let (lock, ready) = &*state;
            {
                let mut round = lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if round.answered {
                        return;
                    }
                    let failed =
                        |j: &usize| round.done.iter().any(|(k, r, _)| k == j && r.is_err());
                    let left = delay.saturating_sub(t0.elapsed());
                    if left.is_zero() || before.iter().all(failed) {
                        break;
                    }
                    round = ready
                        .wait_timeout(round, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                round.started.push((i, t0.elapsed()));
            }
            let got = probe(i);
            let mut round = lock.lock().unwrap_or_else(|e| e.into_inner());
            if round.answered {
                return;
            }
            round.answered = got.is_ok();
            round.done.push((i, got, t0.elapsed()));
            ready.notify_all();
        });
    }
    let (lock, ready) = &*state;
    let mut round = lock.lock().unwrap_or_else(|e| e.into_inner());
    while !round.answered && round.done.len() < total {
        round = ready.wait(round).unwrap_or_else(|e| e.into_inner());
    }
    // Late probes see `answered` (or nothing left to wait for) and stop.
    round.answered = true;
    ready.notify_all();
    let done = std::mem::take(&mut round.done);
    let started = std::mem::take(&mut round.started);
    let running = started
        .iter()
        .map(|(i, _)| *i)
        .filter(|i| !done.iter().any(|(j, _, _)| j == i))
        .collect();
    RoundOutcome {
        done,
        running,
        started,
    }
}

/// Tor's head start in a send's race (E2 r9 #1, frozen §9 of
/// RAVEN_ONION_CARRIER_V1): the direct routes get
/// [`raven_core::onion::ONION_HEAD_START`] only while one of them is likely
/// to answer: the friend was on an authenticated LAN link with raven-node
/// lately (`lan_seen_s`: `Some(Some(s))` with `s` within
/// [`LAN_SEEN_SPAN_S`]), or the plan tries a p2p or Internet route first
/// because it carried the last message on this network (`direct_first`).
/// A friend not seen on the LAN lately gets no LAN head start: Tor goes at
/// once with the others (mac-b dialled a stale saved LAN address of a
/// friend on another network first on every send). A LAN address the
/// friend told this computer, or the last one it reached us from, is no
/// such link either (S5: Tor waited 1.5 s for it whenever the plan held
/// one, beyond §9). An older raven-node that cannot say (`lan_seen_s`
/// `None`) keeps it.
fn tor_head_start(has_lan: bool, lan_seen_s: Option<Option<u64>>, direct_first: bool) -> Duration {
    let lan_likely = has_lan
        && match lan_seen_s {
            None => true,
            Some(seen) => seen.is_some_and(|s| s <= LAN_SEEN_SPAN_S),
        };
    if lan_likely || direct_first {
        raven_core::onion::ONION_HEAD_START
    } else {
        Duration::ZERO
    }
}

/// How recent a LAN link with the friend must be for its LAN route to get a
/// head start over Tor (raven-node's own "seen here" span).
const LAN_SEEN_SPAN_S: u64 = 10 * 60;

/// E2 r9 #2: what raven-node saw of `routes` lately (`failed`, IPC
/// `ContactReach`), route by route: the probe's error for each route whose
/// last dial failed lately, with how long ago (`None` for a route with no
/// recent failure: new, changed, or not tried). `known`: routes the probe
/// would not dial (their error is known; age 0).
///
/// Tor is the one route that reaches a friend on another network, and its
/// circuits fail now and then (E2 r40: one slow Tor dial left Tor out of
/// the next eight sends, and only the background retry delivered them):
/// its failure counts only while the friend's own Raven is known to be
/// stopped (its computer refused the LAN dial at an address on this
/// computer's network: [`friend_raven_stopped`]), when Tor cannot reach it
/// either (field K4), or while Tor is busy with the friend
/// (`ContactReach::tor_busy`: it did not reach it lately, and raven-node's
/// outbox already carries a message to it, Tor first, with Tor's full
/// wait): the send queues for that attempt instead of waiting for Tor
/// again (E2 r40: the user never waits twice).
fn recent_failures(
    routes: &[DialRoute],
    reach: &super::ipc_client::ContactReach,
    known: &ProbePlan,
) -> Vec<Option<(String, u64)>> {
    recent_failures_with(
        routes,
        &reach.failed,
        reach.tor_busy,
        reach.lan_seen_s,
        known,
        super::ext::on_our_network,
    )
}

/// What a send says of a Tor route it leaves to raven-node's outbox
/// ([`recent_failures`], `tor_busy`) when Tor's own failure is not known
/// (its dial still runs).
pub(crate) const TOR_BUSY: &str =
    "ONION_UNREACHABLE: Tor has not reached them yet; raven-node's outbox keeps trying over Tor";

/// [`recent_failures`] with "is this address on this computer's network"
/// passed in (tests).
fn recent_failures_with(
    routes: &[DialRoute],
    failed: &[super::ipc_client::RouteFailure],
    tor_busy: bool,
    lan_seen_s: Option<u64>,
    known: &ProbePlan,
    on_net: impl Fn(std::net::IpAddr) -> bool,
) -> Vec<Option<(String, u64)>> {
    // A refusal at a LAN address says the friend's Raven stopped only while
    // raven-node also had a LAN link with the friend lately (`lan_seen_s`,
    // within [`LAN_SEEN_SPAN_S`]); otherwise the address may be an old one
    // that another computer has now, and Tor stays in the race.
    let seen_here = lan_seen_s.is_some_and(|s| s <= LAN_SEEN_SPAN_S);
    let stopped = seen_here && friend_raven_stopped(failed, on_net);
    let failure_of = |route: &DialRoute| {
        failed
            .iter()
            .find(|f| {
                f.carrier == route.carrier.outbox().label() && f.dial.trim() == route.dial.trim()
            })
            .map(|f| (f.error.clone(), f.age_s))
    };
    routes
        .iter()
        .enumerate()
        .map(|(i, route)| match known.known_error(i) {
            Some(e) => Some((e.to_string(), 0)),
            // The outbox carries an earlier message to the friend over Tor:
            // this one waits with it, whatever Tor's last failure said (field
            // test E3 round 2: "every way failed 5 s ago" while the outbox
            // was delivering over Tor).
            None if route.carrier == DialCarrier::Onion && tor_busy && !stopped => Some((
                TOR_BUSY.to_string(),
                failure_of(route).map_or(0, |(_, age)| age),
            )),
            None if route.carrier == DialCarrier::Onion && !stopped => None,
            None => failed
                .iter()
                .find(|f| {
                    f.carrier == route.carrier.outbox().label()
                        && f.dial.trim() == route.dial.trim()
                })
                .map(|f| (f.error.clone(), f.age_s)),
        })
        .collect()
}

/// The friend's Raven is stopped though its computer is here: a LAN dial
/// to an address on this computer's network (`on_net`) was refused lately
/// (nothing listening). Its onion service is that same Raven, so Tor fails
/// too (field K4); anywhere else Tor is the way to try.
fn friend_raven_stopped(
    failed: &[super::ipc_client::RouteFailure],
    on_net: impl Fn(std::net::IpAddr) -> bool,
) -> bool {
    failed.iter().any(|f| {
        let refused = {
            let e = f.error.to_ascii_lowercase();
            e.contains("connection refused") || e.contains("actively refused")
        };
        f.carrier == DialCarrier::Lan.outbox().label()
            && refused
            && f.dial
                .trim()
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|a| on_net(a.ip()))
    })
}

/// What a send does with [`recent_failures`] (E2 r9 #2, r38 K4): every
/// route failed lately, at least one of them dialled (not only a known
/// error): queue at once, with these errors as the probe's, and the oldest
/// failure's age. Otherwise `None`.
fn every_route_failed(
    routes: &[DialRoute],
    recent: &[Option<(String, u64)>],
    known: &ProbePlan,
) -> Option<(Vec<String>, u64)> {
    let dialled = (0..routes.len()).any(|i| known.known_error(i).is_none());
    // Nothing known (a first message, an older raven-node): no row at all.
    if routes.is_empty()
        || recent.len() != routes.len()
        || !dialled
        || recent.iter().any(Option::is_none)
    {
        return None;
    }
    let oldest = recent
        .iter()
        .flatten()
        .map(|(_, age)| *age)
        .max()
        .unwrap_or(0);
    let errors = routes
        .iter()
        .zip(recent.iter().flatten())
        .map(|(route, (e, _))| {
            if routes.len() > 1 {
                format!("{} {}: {e}", route.carrier.label(), dial_shown(route))
            } else {
                e.clone()
            }
        })
        .collect();
    Some((errors, oldest))
}

/// Why a send queued without dialling ([`every_route_failed`]), in one
/// line: Tor left to raven-node's outbox, which is already trying it for
/// an earlier message ([`TOR_BUSY`]: nothing failed), or every way failed
/// `age_s` seconds ago.
fn not_dialled_line(who: &str, recent: &[Option<(String, u64)>], age_s: u64) -> String {
    if recent.iter().flatten().any(|(e, _)| e == TOR_BUSY) {
        format!(
            "Raven is already trying to reach {who} over Tor with an earlier message; this one \
             waits with it"
        )
    } else {
        format!("every way to {who} failed {age_s} s ago; not tried again now")
    }
}

/// The routes a send leaves out of its race because they failed lately
/// (E2 r38 K4: "only re-probe the routes that have not failed lately"):
/// (route index, the error its probe reports, said as not tried again).
/// Routes whose error is known already are not repeated.
fn skipped_routes(recent: &[Option<(String, u64)>], known: &ProbePlan) -> Vec<(usize, String)> {
    recent
        .iter()
        .enumerate()
        .filter(|(i, _)| known.known_error(*i).is_none())
        .filter_map(|(i, r)| {
            r.as_ref().map(|(e, age)| {
                if e == TOR_BUSY {
                    (i, format!("{e} (not tried again now)"))
                } else {
                    (i, format!("{e} (failed {age} s ago; not tried again now)"))
                }
            })
        })
        .collect()
}

/// A message dial over Tor that did not get through right after Tor
/// answered the send's check (E2 r40): its words say so
/// (`ext::cause_sentence`), never "did not answer at onion:...".
pub(crate) const ONION_CHECKED_THEN_LOST: &str = "ONION_CHECKED_THEN_LOST";

/// A message dial over Tor that failed within this gets a second try in the
/// same send (a slower failure goes to raven-node's queue, which tries Tor
/// again at once: the send never waits two full Tor deadlines).
const ONION_SECOND_TRY_WITHIN: Duration = Duration::from_secs(30);

/// The message dial over Tor after Tor answered this send's check (E2 r40:
/// "onion_dial Tor answered first (21.7 s)", then the message's own Tor
/// connection failed and the words blamed the address). The check's link
/// is closed once it answers, so the message makes a connection of its
/// own: one that fails within `second_within` gets one more try at once
/// (the same sealed envelope; a copy that did arrive is answered as a
/// duplicate, never shown twice), and a failure says that Tor answered
/// ([`ONION_CHECKED_THEN_LOST`]), a link that closed after the write too
/// (T1 c: the send's loop tells a superseded session's refusal apart). The
/// failure it tells is the second's, unless the first says more may have
/// reached the friend ([`frames_reach`]): its own frames went out, or may
/// have, and the second's did not (an earlier link's may have), or an
/// earlier link's did and nothing of the second's. A close after the first
/// try's write is then told as a lost link, as the second try's failure
/// was: the link was lost, never a refusal that ends a row.
fn dial_after_tor_check<T>(
    second_within: Duration,
    mut dial: impl FnMut() -> Result<T, String>,
    note: &mut dyn FnMut(String),
) -> Result<T, String> {
    let started = Instant::now();
    match dial() {
        // T1 (c), Tor messaging audit 2026-11: a link that closed after the
        // write (`_DIAL_PEER_CLOSED`) is a lost Tor link far more often than
        // the friend refusing: it gets the second try too (§9), and a copy
        // that did arrive is answered as a duplicate.
        Err(first) => {
            let again = if started.elapsed() < second_within {
                if super::ext::verbose() {
                    eprintln!(
                        "{C_DIM}Tor answered the check, but the message's own Tor connection \
                         failed; trying it once more{C_RESET}"
                    );
                }
                note(format!(
                    "Tor message dial: second try after {:.1} s ({:?})",
                    started.elapsed().as_secs_f64(),
                    super::ext::classify_cause(&first)
                ));
                // A second try that says less may have reached the friend
                // than the first ([`frames_reach`]: the first's own frames
                // went out, or may have, the second's did not) hides what
                // the friend may hold, so the send goes by the first. Its
                // close after the write is told as a lost link (as
                // `dial_on_links` tells an earlier link's): the second try
                // did not get through either, so it is not the friend's
                // refusal of a superseded session's row (T1 c), which would
                // end the row and ask the friend again.
                dial().map_err(|e| {
                    if frames_reach(&first) > frames_reach(&e) {
                        first.replace(PEER_REFUSED_CODE, LINK_LOST_CODE)
                    } else {
                        e
                    }
                })
            } else {
                note(format!(
                    "Tor message dial: no second try, it failed after {:.1} s ({:?})",
                    started.elapsed().as_secs_f64(),
                    super::ext::classify_cause(&first)
                ));
                Err(first)
            };
            again.map_err(|e| format!("{ONION_CHECKED_THEN_LOST}: {e}"))
        }
        other => other,
    }
}

/// Refusal for chat text that starts with the app channel's reserved prefix.
pub(crate) const RESERVED_PREFIX_REFUSAL: &str =
    "NOT SENT: messages may not start with the reserved prefix RVNAPP/, RVNGRP/ or RVNATT/";

pub fn run_pair_init_and_send_routes(
    data_dir: &Path,
    id: &Identity,
    routes: &[DialRoute],
    probe_plan: &ProbePlan,
    peer_pub_hex: &str,
    text: &str,
    ctx: &SendCtx,
) -> Result<DialRoute, String> {
    // Agent payloads (`RVNAPP/…`) travel only through raven-node's app
    // channel; chat text never starts with the reserved prefix. (An
    // attachment's offer the app engine made is the one exception:
    // `send_text_allowed`.)
    if !send_text_allowed(text) {
        return Err(RESERVED_PREFIX_REFUSAL.into());
    }
    if !trace_delivery::live_pair_init_outbound_ready() {
        return Err(trace_delivery::production_gate_status().into());
    }
    let first = routes
        .first()
        .ok_or_else(|| "no host:port to dial — refusing LocalListenQueue fallback".to_string())?;
    for route in routes {
        if let Some(hold) = route.carrier.hold() {
            return Err(hold.into());
        }
        let peer = route.dial.as_str();
        if matches!(
            route.carrier,
            DialCarrier::P2p | DialCarrier::Nearby | DialCarrier::Onion
        ) {
            if !route.carrier.plausible(peer) {
                return Err(format!(
                    "valid {} {} required",
                    route.carrier.label(),
                    match route.carrier {
                        DialCarrier::P2p => "/p2p/<PeerId> address",
                        DialCarrier::Onion => "onion:<onion key> route",
                        _ => "nearby:<contact key> route",
                    }
                ));
            }
        } else if !peer.contains(':')
            || peer.eq_ignore_ascii_case("local-listen")
            || peer.eq_ignore_ascii_case("local")
        {
            return Err(format!(
                "valid {} host:port required — refusing LocalListenQueue fallback",
                route.carrier.label()
            ));
        }
    }
    let peer_pub = parse_pub_hex(peer_pub_hex)?;
    // Internet and p2p delivery only for a verified (pinned) contact: refuse
    // before anything is dialled (`--peer … --carrier internet` included).
    if let Some(route) = routes.iter().find(|r| r.carrier != DialCarrier::Lan) {
        let pinned = raven_core::contact_is_pinned(data_dir, &peer_pub)?;
        if routes.iter().any(|r| {
            r.carrier != DialCarrier::Lan
                && !raven_core::carrier_allowed_for_contact(r.carrier.outbox(), pinned)
        }) {
            return Err(unverified_carrier_text(
                &ctx.display_name(),
                carrier_word(route.carrier),
                &format!(
                    "raven contact verify --address {}",
                    raven_core::encode_address(&peer_pub)
                ),
                &pin_command_hint(&peer_pub),
            ));
        }
    }
    ensure_lab_local_material(data_dir, id)?;
    let (local_cert, registry) = ensure_local_device_cert(data_dir, id)?;
    let handoff = OutboxHandoff::new(data_dir, routes, peer_pub, ctx.choice)
        .with_custody(ctx.custody_ok)
        .with_local(id.public_key_bytes())
        .leaving_out(&ctx.unrecorded);
    // With a confirmed session the message can be queued for raven-node's
    // outbox whatever the probe says, so an unreachable peer costs ~10 s here,
    // not a full dial timeout. Without one, with the long message horizon on,
    // it can wait too: it is parked ([`park_new_message`]) and raven-node sets
    // up the connection (T10, Tor messaging audit 2026-11: after a 24 h
    // session ended every send waited out Tor's full check and ignored what
    // raven-node saw lately). Only a message that can do neither needs the
    // probe's answer. Read for each look (below): after hours in the
    // background the session may have ended.

    // Routes not to probe keep their known error whatever the order.
    let known = probe_plan;
    // A plan that does not match these routes is plan order, nothing taught.
    let in_order;
    let probe_plan = if probe_plan.order.len() == routes.len() {
        probe_plan
    } else {
        in_order = ProbePlan::in_order(routes.len());
        &in_order
    };
    // The look at the friend, made again when Keep watch's pause of the app
    // came into it (`LookingAtFriend::end`).
    let mut looks = 0;
    let (probes_started, probed, probe_errors, answered) = loop {
        looks += 1;
        // A pause that holds the profile now would have this look made in
        // the background for nothing (a look a pause came into is made
        // again): the send waits first, with nothing held.
        wait_while_sends_paused(data_dir, &peer_pub);
        let can_queue = matches!(offline_send_target(data_dir, &peer_pub), Ok(Some(_)));
        let first_message = !can_queue && park_device(data_dir, &peer_pub).is_none();
        let probe_timeout = if first_message {
            DIAL_IPC_TIMEOUT
        } else {
            QUEUEABLE_PROBE_TIMEOUT
        };
        // From here to the end of the probes: questions over the profile's
        // socket only (Keep watch's pause does not wait for them).
        let looking = LookingAtFriend::start(data_dir);
        let probes_started = now_ms();
        // (index into `routes`, reached the contact) per probe, for the memory.
        let mut probed: Vec<(usize, bool)> = Vec::new();
        let mut probe_errors: Vec<String> = Vec::new();
        // (route index, the route dialled, the friend's offer).
        let mut answered: Option<(usize, DialRoute, raven_core::LanBundle)> = None;
        // What raven-node saw of the contact lately (E2 r9 #1, #2): its LAN
        // sightings for Tor's head start, and the routes that just failed.
        let asked: Vec<(String, String)> = routes
            .iter()
            .map(|r| {
                (
                    r.carrier.outbox().label().to_string(),
                    r.dial.trim().to_string(),
                )
            })
            .collect();
        let reach = super::ipc_client::contact_reach_within(
            data_dir,
            peer_pub_hex,
            &asked,
            CONTACT_REACH_WAIT,
        );
        // E2 r9 #2: every route of a message that can be queued failed moments
        // ago, with no sign of the contact since and no new route: queued at
        // once ("Raven keeps trying"), not dialled again (10 sends to an
        // unreachable friend took 13 s each).
        let recent = reach
            .as_ref()
            .filter(|_| !first_message)
            .map(|r| recent_failures(routes, r, known))
            .unwrap_or_default();
        let skip = every_route_failed(routes, &recent, known);
        // Some routes failed lately, not all: the race leaves those out (r38
        // K4); a first message always tries every route.
        let partial;
        let known = match skipped_routes(&recent, known) {
            left_out if skip.is_none() && !left_out.is_empty() && left_out.len() < routes.len() => {
                partial = known.with_known(left_out);
                &partial
            }
            _ => known,
        };
        if let Some((errors, age_s)) = skip {
            if !ctx.chat {
                eprintln!(
                    "{C_DIM}{}{C_RESET}",
                    not_dialled_line(&ctx.display_name(), &recent, age_s)
                );
            }
            // D1 (b): the same, in counts.
            let busy = recent.iter().flatten().any(|(e, _)| e == TOR_BUSY);
            send_note(
                &peer_pub,
                &if busy {
                    "not dialled: Tor is busy with an earlier message (the outbox carries it)"
                        .to_string()
                } else {
                    format!("not dialled: every way failed {age_s} s ago")
                },
            );
            probe_errors = errors;
        }
        let head_start = tor_head_start(
            routes.iter().any(|r| r.carrier == DialCarrier::Lan),
            reach.as_ref().map(|r| r.lan_seen_s),
            probe_plan
                .order
                .first()
                .and_then(|&i| routes.get(i))
                .is_some_and(|r| matches!(r.carrier, DialCarrier::P2p | DialCarrier::Internet))
                && probe_plan.remembers_a_route(),
        );
        // A first message probes again (up to FIRST_MESSAGE_PROBES rounds) while
        // the friend's computer answers and closes the link: one refusal for
        // now was final before, and only a retyped message went out (E1).
        for round in 0..FIRST_MESSAGE_PROBES {
            if !probe_errors.is_empty() && round == 0 {
                // Every route failed just now (#2): nothing to probe.
                break;
            }
            if round > 0 {
                if answered.is_some() || !probe_again(!can_queue, &probe_errors) {
                    break;
                }
                std::thread::sleep(FIRST_MESSAGE_PROBE_PAUSE);
                probed.clear();
                probe_errors.clear();
            }
            let order: Vec<usize> = probe_plan
                .order
                .iter()
                .copied()
                .filter(|&i| i < routes.len())
                .collect();
            // The race (design 2026-10-tor-fallback §2; E2 r9 #1): every route
            // at once, the direct ones a moment apart, Tor after its head start
            // (none for a friend not seen on the LAN lately) or as soon as the
            // direct ones failed. Probes carry no message, so two at once can
            // send nothing twice.
            let onion = routes.iter().position(|r| r.carrier == DialCarrier::Onion);
            let probe = route_prober(data_dir, routes, known, peer_pub_hex, probe_timeout);
            let stagger = if probe_plan.remembers_a_route() {
                REMEMBERED_STAGGER
            } else {
                DIRECT_STAGGER
            };
            let outcome = probe_round(&order, onion, head_start, stagger, probe);
            let ended = outcome.done.last().map(|(_, _, at)| *at);
            // A route still running when another answered lost the race: for
            // the route memory it did not answer (a black-holed LAN address is
            // otherwise never seen to fail, and stays first).
            let lost = outcome.running.clone();
            for &i in &outcome.running {
                if let Some(route) = routes.get(i).filter(|_| super::ext::verbose()) {
                    eprintln!(
                        "{C_DIM}{}{C_RESET}",
                        race_line(
                            route,
                            outcome.started_at(i),
                            "did not answer before another way did",
                            ended.unwrap_or_default()
                        )
                    );
                }
            }
            let started: Vec<Duration> = outcome
                .done
                .iter()
                .map(|(i, _, _)| outcome.started_at(*i))
                .collect();
            for ((i, probe, took), started) in outcome.done.into_iter().zip(started) {
                let route = &routes[i];
                // Technical details on demand: what each route did, in the order
                // they finished, when it started and when it ended.
                if super::ext::verbose() {
                    let what = match &probe {
                        Ok(_) => "answered first",
                        Err(e) if e.starts_with(TOR_BUSY) => {
                            "not tried again (raven-node's outbox is trying Tor)"
                        }
                        Err(e) if e.ends_with("not tried again now)") => {
                            "not tried again (it failed lately)"
                        }
                        Err(_) => "did not answer",
                    };
                    eprintln!("{C_DIM}{}{C_RESET}", race_line(route, started, what, took));
                }
                match probe {
                    Ok((dialled, bundle)) => {
                        // Evidence only when it is the contact's own bundle (checked
                        // again below, where a mismatch refuses the send).
                        let ok = bundle.cert.user_ed_pub == peer_pub
                            || bundle.cert.device_ed_pub == peer_pub;
                        probed.push((i, ok));
                        answered = Some((i, dialled, bundle));
                        break;
                    }
                    Err(mut e) => {
                        probed.push((i, false));
                        // The probe ended before raven-node's own dial: its last check
                        // of this contact may already say why.
                        if route.carrier == DialCarrier::P2p
                            && e.contains("the probe was cut short")
                            && !e.contains(raven_core::reach_diag::REACH_TAG)
                        {
                            if let Some(d) = last_check(data_dir, peer_pub_hex) {
                                e = format!("{e}; {}", d.render());
                            }
                        }
                        probe_errors.push(if routes.len() > 1 {
                            format!("{} {}: {e}", route.carrier.label(), dial_shown(route))
                        } else {
                            e
                        });
                    }
                }
            }
            if answered.is_some() {
                probed.extend(lost.into_iter().map(|i| (i, false)));
            }
        }
        // Keep watch's pause of the app (iOS): the send waits with nothing held
        // and no store open, and goes on (the route memory first) when the app
        // is opened again; a look the pause came into is made again.
        if looking.end(data_dir, &peer_pub) && looks < MOST_LOOKS {
            send_note(
                &peer_pub,
                "looks again: Raven was in the background meanwhile",
            );
            continue;
        }
        break (probes_started, probed, probe_errors, answered);
    };
    // Outside the send lock (the memory has its own).
    probe_plan.teach(data_dir, &peer_pub, &probed, probes_started);
    // From here on the send reads and writes per-peer session state: serialise it
    // with every other `ash send` to this peer (see `PeerSendLock`). After the
    // probe, so an unreachable peer's timeouts are not serialised.
    let send_lock = SendLockHold::new(
        data_dir,
        peer_pub,
        acquire_send_lock_noting(data_dir, &peer_pub, &ctx.display_name())?,
    );
    // `used`: the route as planned (what the caller knows); `route`: the
    // one dialled (a LAN name the race resolved, at its address).
    let (used, route, peer_bundle) = match answered {
        Some((i, dialled, bundle)) => (routes[i].clone(), dialled, bundle),
        // Peer asleep / unreachable on every route: the RLB1 probe is not needed
        // to stage a message into an already-confirmed session, so do that (on
        // the first route) instead of dropping the text.
        None => {
            let ctx = SendCtx {
                dial: ctx_dial(first),
                ..ctx.clone()
            };
            return send_when_peer_unreachable(
                data_dir,
                id,
                &registry,
                &local_cert,
                &first.dial,
                peer_pub_hex,
                &peer_pub,
                text,
                first.carrier,
                probe_errors.join("; "),
                &ctx,
                &handoff,
                &send_lock,
            )
            .map(|()| first.clone());
        }
    };
    // The address the texts name: none for Tor (never an onion address in
    // a send's words; E2 r40 said "did not answer at onion:...").
    let ctx = &SendCtx {
        dial: ctx_dial(&route),
        ..ctx.clone()
    };
    let (peer, carrier) = (route.dial.as_str(), route.carrier);
    if peer_bundle.cert.user_ed_pub != peer_pub && peer_bundle.cert.device_ed_pub != peer_pub {
        return Err("RLB1 identity does not match --peer-pub-hex / contact".into());
    }
    cache_peer_bundle(data_dir, &peer_bundle)?;

    let reset_live = session_reset_live_enabled();
    let cert_renewed =
        reset_live && reset_prepass(data_dir, id, &peer_bundle, &route, peer_pub_hex, ctx);
    let existing = session_for_new_message(data_dir, &peer_bundle.cert.device_ed_pub)?;
    let record_key = if let Some(existing) = existing {
        existing
    } else {
        // Before a new session exists: was there one with this contact?
        let remembered = super::ext::session_remembered(data_dir, &peer_bundle.cert.device_ed_pub);
        // PairInit (addresses and trust material in clear, PairInit V1 §7) only
        // rides a carrier whose Raven Noise session ends at the contact.
        if !carrier.outbox().confidential_to_endpoint() {
            return Err(not_sent_text(
                ctx,
                &format!(
                    "{} is not confidential to the endpoint; no PairInit on it",
                    carrier.label()
                ),
                true,
            ));
        }
        let (init, key) = create_initiator_pair_init(data_dir, id, &peer_bundle)?;
        let init_frame = wrap_pair_init(id, &init)?;
        // A responder that does not list us as a contact already closed the RLB1
        // probe above after our hello (`LINK_NOT_ACCEPTED`). Should it refuse the
        // PairInit itself ("pair init refused: peer is not a local contact"), it
        // says nothing on the wire, so the dial ends in a silent close;
        // `not_sent_text` names the likely cause (and nothing was queued).
        // Field test E3 round 2 (a message LOST): Tor answered the check,
        // then this PairInit over Tor timed out, and the message was NOT
        // SENT. One that can wait is parked instead ([`pair_init_lost`]).
        // T10 (2), Tor messaging audit 2026-11: a PairInit whose
        // PairResponse did not come back (a dial error that is not the
        // friend refusing, or no PairResponse among the replies) is sent
        // once more, the same bytes, within PAIR_INIT_AGAIN_WITHIN: the
        // friend answers an exact replay from its cache (PairInit §6). A
        // lost PairResponse left the friend holding a session this side
        // never finished, and the friend's messages under it were refused.
        let started = Instant::now();
        let dial_init = || {
            pair_response_of(
                ipc_carrier_dial_patient(
                    data_dir,
                    carrier,
                    peer,
                    peer_pub_hex,
                    std::slice::from_ref(&init_frame),
                ),
                carrier,
            )
        };
        // A replay that fails as well changes nothing: the first failure is
        // what the message waits on (a friend that refuses only the replay
        // never turns a message that can wait into NOT SENT).
        let response = match dial_init() {
            Err(e) if !is_peer_refusal(&e) && started.elapsed() < PAIR_INIT_AGAIN_WITHIN => {
                dial_init().map_err(|_| e)
            }
            other => other,
        };
        let response = match response {
            Ok(response) => response,
            Err(e) => {
                return pair_init_lost(data_dir, id, &peer_pub, text, carrier, &e, ctx, &handoff)
                    .map(|()| used.clone())
            }
        };
        let mut store = IndexedSessionStore::open(data_dir).map_err(|e| e.redacted_display())?;
        let now = now_ms();
        store
            .confirm_verified_pair_response(&key, &init, &response, now)
            .map_err(|e| {
                // Dated in our future (cutoff pack CP.7): the contact's clock
                // runs ahead, which raven-node noted from this reply, so the
                // outcome can say so (the refusal itself is unchanged).
                let raw = e.redacted_display();
                if raven_core::clock_skew::future_by_ms(response.created_at_ms, now).is_some() {
                    not_sent_text(ctx, &raw, true)
                } else {
                    raw
                }
            })?;
        // Session-reset metadata: we initiated it, over a local route or not.
        let _ = store.mark_session_initiated(
            &key,
            &peer_bundle.cert.device_ed_pub,
            local_network_route(&route),
            false,
            now_ms(),
        );
        trace_delivery::trace_event(
            "ash/pair_init_lab.rs:run_pair_init_and_send",
            "TRACE_PAIR_RESPONSE_CONFIRMED",
            "SESSION_CONFIRMED",
            Some(&hex::encode(&init.init_id[..4])),
            Some(carrier.label()),
        );
        if cert_renewed {
            ctx.say_new_connection_after_reset();
        } else {
            ctx.say_connection_set_up(super::ext::talked_before(remembered, || {
                super::ext::history_with(data_dir, peer_pub_hex)
            }));
        }
        key
    };

    let mut reset = SendReset {
        enabled: reset_live,
        ..SendReset::default()
    };
    let first = send_indexed_text(
        data_dir,
        id,
        &registry,
        &local_cert,
        &record_key,
        text,
        peer,
        peer_pub_hex,
        &peer_bundle.cert,
        carrier,
        None,
        ctx,
        &handoff,
        &send_lock,
        &mut reset,
    );
    let error = match first {
        Err(error) if reset.restart => error,
        other => return other.map(|()| used.clone()),
    };
    // The contact said it no longer holds the session (design §11.3): set up a
    // new one and send again, once. Its waiting messages, possibly including
    // this one, were re-sealed by the step.
    let peer_dev = peer_bundle.cert.device_ed_pub;
    let step = run_reset_and_report(
        data_dir,
        id,
        &peer_dev,
        &route,
        peer_pub_hex,
        ctx,
        usize::from(reset.own_mid.is_some()),
    );
    let resealed = matches!(step, Some(ResetStep::Resealed(_)));
    match find_sendable_peer_session(data_dir, &peer_dev)? {
        Some(key) if resealed || reset.own_mid.is_none() => {
            let mut again = SendReset {
                enabled: true,
                queried: true,
                restart: false,
                own_mid: reset.own_mid,
            };
            let result = send_indexed_text(
                data_dir,
                id,
                &registry,
                &local_cert,
                &key,
                text,
                peer,
                peer_pub_hex,
                &peer_bundle.cert,
                carrier,
                None,
                ctx,
                &handoff,
                &send_lock,
                &mut again,
            );
            match (result, reset.own_mid) {
                (Ok(()), _) => Ok(used.clone()),
                // The user's own text is durably queued as its re-sealed copy
                // (or already delivered): never "not sent, send it again".
                (Err(error), Some(mid)) => {
                    own_message_outcome(data_dir, &peer_dev, &mid, &error, text, ctx, &handoff)
                        .map(|()| used.clone())
                }
                (Err(error), None) => Err(error),
            }
        }
        _ => match reset.own_mid {
            // Safe in the retired session; raven-node keeps working on it.
            Some(mid) => {
                let code = match &step {
                    Some(ResetStep::Held { code, .. }) => *code,
                    _ => raven_core::session_reset::code::PEER_RESET,
                };
                let expires = IndexedSessionStore::open(data_dir)
                    .ok()
                    .and_then(|s| s.retired_undelivered_messages_for_recipient(&peer_dev).ok())
                    .and_then(|rows| {
                        rows.into_iter()
                            .find(|r| r.message_id == mid)
                            .map(|r| envelope_expiry(&r.immutable_envelope_bytes))
                    })
                    .unwrap_or_else(|| now_ms() + 24 * 3_600_000);
                Err(queued_text(
                    ctx,
                    &format!("{code}; mid={}…", hex::encode(&mid[..4])),
                    &quoted_preview(text),
                    &handoff.note_own(&mid, expires),
                ))
            }
            None => Err(error),
        },
    }
}

/// A PairInit that failed within this is sent once more (T10 2): the
/// second try of a Tor message dial's own (§9).
const PAIR_INIT_AGAIN_WITHIN: Duration = ONION_SECOND_TRY_WITHIN;

/// The PairResponse among a PairInit dial's `replies`, or why there is none
/// (the dial's error, or `WAITING_FOR_PAIR_RESPONSE` with what came back).
fn pair_response_of(
    replies: Result<Vec<Vec<u8>>, String>,
    carrier: DialCarrier,
) -> Result<raven_core::PairResponse, String> {
    let replies = replies?;
    first_pair_response(&replies).ok_or_else(|| {
        let kinds: Vec<String> = replies
            .iter()
            .map(|f| {
                if parse_peer_offer(f).is_ok() {
                    "rlb1".into()
                } else {
                    format!("{:?}", classify_packed_envelope(f))
                }
            })
            .collect();
        format!(
            "WAITING_FOR_PAIR_RESPONSE: no PairResponse on {} ({} frames: {})",
            carrier.label(),
            replies.len(),
            kinds.join(",")
        )
    })
}

/// Refusal for a LAN send to an unverified contact at an address that is not
/// on the local network (owner decision 2026-10-08: unverified contacts are
/// LAN only). Nothing was dialled.
pub(crate) fn unverified_remote_lan_text(
    who: &str,
    reason: &str,
    verify_cmd: &str,
    pin_cmd: &str,
) -> String {
    format!(
        "NOT SENT: {who} is not verified, and {reason}: an unverified contact is reached only \
         at addresses on your local network. Compare the fingerprint with {who} by phone or in \
         person (run: {verify_cmd}), then pin it: {pin_cmd}. Nothing was dialled. \
         ({CONTACT_NOT_VERIFIED})"
    )
}

/// `raven contact add …` that pins the contact whose key is `peer`, for the
/// verified-contact refusal (the existing verify command only shows the
/// fingerprint; adding again with `--verify-fp` pins it).
pub(crate) fn pin_command_hint(peer: &[u8; 32]) -> String {
    format!(
        "raven contact add --address {} --pub-hex {} --verify-fp <the fingerprint they read out>",
        raven_core::encode_address(peer),
        hex::encode(peer)
    )
}

/// The order the RLB1 probe tries a send's routes in, and what it teaches
/// (`raven_core::route_memory`, lab only). `planned`: the routes as planned
/// (saved / learned / env addresses, before an unverified contact's LAN name
/// is resolved), index-aligned with the routes dialled.
pub(crate) struct ProbePlan {
    planned: Vec<OutboxRoute>,
    order: Vec<usize>,
    preferred: Option<OutboxRoute>,
    net: Option<String>,
    /// (route index, probe error): routes the probe does not ask raven-node
    /// about, because that error is already known (cutoff F1: an unverified
    /// contact's saved name that does not resolve now).
    unresolved: Vec<(usize, String)>,
    /// Route indices whose LAN name the race resolves itself, within
    /// [`raven_core::outbox::LOCALIZE_RACE_TIMEOUT`] (N3: a card's LAN
    /// name beside another carrier's route).
    in_race: Vec<usize>,
    /// The order is learning connectivity's (Phase 6a): the route memory is
    /// neither read nor taught (OD6a-10).
    learned: bool,
}

impl ProbePlan {
    /// Learning connectivity's carrier order when raven-node uses one for
    /// this contact (Phase 6a: IPC `LearningPlan` answers `state=on`, within
    /// [`LEARNING_PLAN_TIMEOUT`]); otherwise (an older raven-node, the hold,
    /// learning off, no answer in time) the contact's remembered route
    /// first, when this network has one. With learning and the memory off
    /// (release) nothing is read and no socket is opened: plan order.
    pub(crate) fn remembered(data_dir: &Path, peer: &[u8; 32], planned: Vec<OutboxRoute>) -> Self {
        // The learning gate is the same in ash and the raven-node it starts.
        let asked = raven_core::learning::learning_live().then(|| {
            super::ipc_client::learning_plan_within(
                data_dir,
                &hex::encode(peer),
                LEARNING_PLAN_TIMEOUT,
            )
        });
        Self::planned_on(data_dir, peer, planned, route_memory::network_tag(), asked)
    }

    /// [`Self::remembered`] on network `net`, with raven-node's answer to
    /// `LearningPlan` (`None`: not asked).
    fn planned_on(
        data_dir: &Path,
        peer: &[u8; 32],
        planned: Vec<OutboxRoute>,
        net: Option<String>,
        asked: Option<Result<Option<super::ipc_client::LearningPlan>, String>>,
    ) -> Self {
        match asked.and_then(|a| learned_order(&planned, a)) {
            Some(order) => Self {
                planned,
                order,
                preferred: None,
                net: None,
                unresolved: Vec::new(),
                in_race: Vec::new(),
                learned: true,
            },
            None => Self::remembered_on(data_dir, peer, planned, net),
        }
    }

    /// [`Self::remembered`] on network `net`.
    fn remembered_on(
        data_dir: &Path,
        peer: &[u8; 32],
        planned: Vec<OutboxRoute>,
        net: Option<String>,
    ) -> Self {
        let preferred = route_memory::preferred_route(data_dir, peer, net.as_deref(), now_ms());
        let order = route_memory::probe_order(&planned, preferred.as_ref());
        Self {
            planned,
            order,
            preferred,
            net,
            unresolved: Vec::new(),
            in_race: Vec::new(),
            learned: false,
        }
    }

    /// Plan order, nothing read or taught.
    pub(crate) fn in_order(n: usize) -> Self {
        Self {
            planned: Vec::new(),
            order: (0..n).collect(),
            preferred: None,
            net: None,
            unresolved: Vec::new(),
            in_race: Vec::new(),
            learned: false,
        }
    }

    #[cfg(test)]
    fn with(planned: Vec<OutboxRoute>, preferred: Option<OutboxRoute>, net: Option<&str>) -> Self {
        let order = route_memory::probe_order(&planned, preferred.as_ref());
        Self {
            planned,
            order,
            preferred,
            net: net.map(str::to_string),
            unresolved: Vec::new(),
            in_race: Vec::new(),
            learned: false,
        }
    }

    /// This plan, with (route index, probe error) for each route whose
    /// probe error is already known: such a route is not probed, it fails
    /// with that error.
    pub(crate) fn with_unresolved(mut self, unresolved: Vec<(usize, String)>) -> Self {
        self.unresolved = unresolved;
        self
    }

    /// This plan, with the routes whose LAN name the race resolves itself
    /// ([`Self::in_race`]).
    pub(crate) fn resolving_in_race(mut self, in_race: Vec<usize>) -> Self {
        self.in_race = in_race;
        self
    }

    /// Route `i`'s LAN name is resolved in the race.
    fn resolves_in_race(&self, i: usize) -> bool {
        self.in_race.contains(&i)
    }

    /// The known probe error of route `i`, when it is not to be probed.
    fn known_error(&self, i: usize) -> Option<&str> {
        self.unresolved
            .iter()
            .find(|(j, _)| *j == i)
            .map(|(_, e)| e.as_str())
    }

    /// This plan with `more` routes whose error is known (not dialled).
    fn with_known(&self, more: Vec<(usize, String)>) -> ProbePlan {
        ProbePlan {
            planned: self.planned.clone(),
            order: self.order.clone(),
            preferred: self.preferred.clone(),
            net: self.net.clone(),
            unresolved: self.unresolved.iter().cloned().chain(more).collect(),
            in_race: self.in_race.clone(),
            learned: self.learned,
        }
    }

    /// The order comes from learning connectivity or the route memory (a
    /// route that carried the last message on this network goes first), not
    /// plan order alone.
    fn remembers_a_route(&self) -> bool {
        let reordered = self.order.iter().enumerate().any(|(n, &i)| n != i);
        self.preferred.is_some() || (self.learned && reordered)
    }

    /// The index of the route tried first.
    pub(crate) fn first(&self) -> usize {
        self.order.first().copied().unwrap_or(0)
    }

    /// Teach the memory what the probes saw: `probed` holds (index, reached)
    /// in probe order, mapped back to the planned routes (a resolved LAN
    /// literal is never stored).
    fn teach(&self, data_dir: &Path, peer: &[u8; 32], probed: &[(usize, bool)], started_ms: u64) {
        // A learned order supersedes the memory: nothing is taught.
        if self.planned.is_empty() || self.learned {
            return;
        }
        // A nearby route is derived live and is never route evidence
        // (Phase 5): what it did teaches nothing, and it is not planned here.
        let dialled: Vec<(OutboxRoute, bool)> = probed
            .iter()
            .filter_map(|(i, ok)| Some((self.planned.get(*i)?.clone(), *ok)))
            .filter(|(r, _)| r.carrier != OutboxCarrier::Nearby)
            .collect();
        let planned: Vec<OutboxRoute> = self
            .planned
            .iter()
            .filter(|r| r.carrier != OutboxCarrier::Nearby)
            .cloned()
            .collect();
        let _ = route_memory::learn(
            data_dir,
            peer,
            &planned,
            self.preferred.as_ref(),
            &dialled,
            self.net.as_deref(),
            started_ms,
            now_ms(),
        );
    }
}

/// The probe order of `planned` (as indices) by raven-node's learned
/// carrier order, when its answer asks for it (`state=on`): a stable sort
/// by each route's carrier label in `order`; a carrier it does not name goes
/// after the named ones, and a nearby route keeps its slot (learning never
/// ranks nearby). `None`: no such answer (an error, an older raven-node or
/// the hold, learning shadowed or off), so today's order.
fn learned_order(
    planned: &[OutboxRoute],
    asked: Result<Option<super::ipc_client::LearningPlan>, String>,
) -> Option<Vec<usize>> {
    let plan = asked.ok().flatten().filter(|p| p.state == "on")?;
    let rank = |c: OutboxCarrier| {
        plan.order
            .iter()
            .position(|label| label == c.label())
            .unwrap_or(plan.order.len())
    };
    let slots: Vec<usize> = (0..planned.len())
        .filter(|i| planned[*i].carrier != OutboxCarrier::Nearby)
        .collect();
    let mut ranked = slots.clone();
    ranked.sort_by_key(|i| rank(planned[*i].carrier));
    let mut order: Vec<usize> = (0..planned.len()).collect();
    for (slot, i) in slots.into_iter().zip(ranked) {
        order[slot] = i;
    }
    Some(order)
}

/// The friends a queued message may be left with, as labels (`label`), and
/// why the first goes first: carry choice's pick in its order when
/// raven-node named one (`carry`, its `LearningPlan` carry rows; a row
/// without a valid key is skipped), else `set`
/// (`deposit_custodians`) with no reason. Pure.
fn custodian_words(
    set: &[([u8; 32], Option<u8>)],
    carry: &[raven_core::ipc::LearningCarry],
    label: impl Fn(&[u8; 32]) -> String,
) -> (Vec<String>, Option<String>) {
    let picked: Vec<([u8; 32], &raven_core::ipc::LearningCarry)> = carry
        .iter()
        .filter_map(|row| {
            let key = <[u8; 32]>::try_from(hex::decode(row.peer_pub_hex.trim()).ok()?).ok()?;
            Some((key, row))
        })
        .collect();
    match picked.first() {
        Some((first, row)) => {
            let words =
                super::ext::carry_first_words(&label(first), &row.met, row.delivered, row.outcomes);
            (picked.iter().map(|(c, _)| label(c)).collect(), Some(words))
        }
        None => (set.iter().map(|(c, _)| label(c)).collect(), None),
    }
}

/// Hands a message this send left undelivered to raven-node's background
/// outbox: records, for that object, the carrier choice and the routes this
/// send planned (so the worker never widens them; the record expires with the
/// envelope) and kicks the worker once per send.
pub(crate) struct OutboxHandoff<'a> {
    data_dir: &'a Path,
    routes: &'a [DialRoute],
    peer: [u8; 32],
    choice: CarrierChoice,
    taken: std::cell::Cell<Option<bool>>,
    custody_ok: bool,
    /// LAN dials never recorded ([`Self::leaving_out`]).
    unrecorded: Vec<String>,
    /// This node's key ([`Self::with_local`]): what names the friends a
    /// queued message may be left with.
    local: Option<[u8; 32]>,
}

impl<'a> OutboxHandoff<'a> {
    /// `choice`: what the send asked for (`SendCtx::choice`); `None` derives
    /// the narrowest choice the routes allow (several carriers: auto; one:
    /// that one), for tests and `run_send_secure_on`.
    pub(crate) fn new(
        data_dir: &'a Path,
        routes: &'a [DialRoute],
        peer: [u8; 32],
        choice: Option<CarrierChoice>,
    ) -> Self {
        let has = |c: DialCarrier| routes.iter().any(|r| r.carrier == c);
        let kinds = [
            DialCarrier::Lan,
            DialCarrier::Internet,
            DialCarrier::P2p,
            DialCarrier::Nearby,
            DialCarrier::Onion,
        ]
        .into_iter()
        .filter(|c| has(*c))
        .count();
        let derived = if kinds > 1 {
            CarrierChoice::Auto
        } else if has(DialCarrier::Internet) {
            CarrierChoice::Internet
        } else if has(DialCarrier::P2p) {
            CarrierChoice::P2p
        } else if has(DialCarrier::Nearby) {
            CarrierChoice::Nearby
        } else if has(DialCarrier::Onion) {
            CarrierChoice::Onion
        } else {
            CarrierChoice::Lan
        };
        Self {
            data_dir,
            routes,
            peer,
            choice: choice.unwrap_or(derived),
            taken: std::cell::Cell::new(None),
            custody_ok: false,
            unrecorded: Vec::new(),
            local: None,
        }
    }

    /// This node's key, so the retry promise can name the friends a queued
    /// message may be left with ([`RetryNote::custodians`]).
    pub(crate) fn with_local(mut self, local: [u8; 32]) -> Self {
        self.local = Some(local);
        self
    }

    /// The learned LAN dials among the routes (`SendCtx::unrecorded`) stay
    /// out of the record: the worker plans what was learned again at every
    /// attempt, through its own on-link filter, so a learned address of a
    /// network this computer has left is never retried from a record
    /// (any-network plan P2.R1, as AppSubmit records none).
    pub(crate) fn leaving_out(mut self, dials: &[String]) -> Self {
        self.unrecorded = dials.to_vec();
        self
    }

    /// Friend custody may carry this send's own message when the send forced
    /// no carrier (`--carrier` absent or `auto`).
    pub(crate) fn with_custody(mut self, custody_ok: bool) -> Self {
        // Nothing is recorded for friend custody while its gate is closed.
        self.custody_ok = custody_ok && raven_core::custody_gate::CustodyGates::current().live;
        self
    }

    /// `record` for this send's own message: the only object a send may mark
    /// for friend custody (an earlier row keeps whatever its own send chose:
    /// its carrier choice, see `record_object_routes`, and its custody).
    pub(crate) fn record_own(&self, message_id: &[u8; 16], expires_at_ms: u64) {
        self.record(message_id, expires_at_ms);
        if self.custody_ok {
            let _ = raven_core::outbox::set_object_custody(self.data_dir, message_id, now_ms());
        }
    }

    /// `note` for this send's own message (see `record_own`).
    pub(crate) fn note_own(&self, message_id: &[u8; 16], expires_at_ms: u64) -> RetryNote {
        // Marked before the kick, so the worker sees it on its first pass.
        self.record_own(message_id, expires_at_ms);
        let (custodians, carry_first) = self.custodian_labels();
        RetryNote {
            expires_at_ms: self.can_wait_until(message_id, expires_at_ms),
            copy_expires_at_ms: expires_at_ms,
            background: self.kicked(),
            custodians,
            carry_first,
        }
    }

    /// The friends (labels) raven-node may leave this send's message with
    /// (`deposit_custodians`): none unless friend custody may carry it.
    /// While raven-node's carry choice has learned about them (Phase 6a
    /// P6.16, its `LearningPlan` carry rows), the ones it picks in its
    /// order, with why the first goes first.
    fn custodian_labels(&self) -> (Vec<String>, Option<String>) {
        let Some(local) = self.local.filter(|_| self.custody_ok) else {
            return (Vec::new(), None);
        };
        let set = raven_core::custody_client::deposit_custodians(
            self.data_dir,
            &local,
            &self.peer,
            now_ms(),
        );
        if set.is_empty() {
            return (Vec::new(), None);
        }
        let contacts = super::load_contacts(self.data_dir).unwrap_or_default();
        let label = |c: &[u8; 32]| {
            let key = hex::encode(c);
            contacts
                .iter()
                .find(|k| k.pub_hex.trim().eq_ignore_ascii_case(&key))
                .map_or_else(|| "a friend".to_string(), |k| k.primary_label())
        };
        custodian_words(&set, &self.carry_rows(), label)
    }

    /// raven-node's carry choice for this contact (IPC `LearningPlan`'s
    /// carry rows, within [`LEARNING_PLAN_TIMEOUT`]), asked only while the
    /// learning gate is live: empty when it learned nothing about them, or
    /// does not answer.
    fn carry_rows(&self) -> Vec<raven_core::ipc::LearningCarry> {
        if !raven_core::learning::learning_live() {
            return Vec::new();
        }
        match super::ipc_client::learning_plan_within(
            self.data_dir,
            &hex::encode(self.peer),
            LEARNING_PLAN_TIMEOUT,
        ) {
            Ok(Some(plan)) if plan.state == "on" => plan.carry,
            _ => Vec::new(),
        }
    }

    /// Did raven-node's outbox take it (its `OutboxKick` was accepted)? An
    /// older service answers with an error: nothing retries it then.
    fn kicked(&self) -> bool {
        if let Some(taken) = self.taken.get() {
            return taken;
        }
        let taken = outbox_kick(self.data_dir, Some(&self.peer));
        self.taken.set(Some(taken));
        taken
    }

    /// Write `message_id`'s route record only (no kick): for an object already
    /// queued whose record was lost.
    pub(crate) fn record(&self, message_id: &[u8; 16], expires_at_ms: u64) {
        let routes: Vec<OutboxRoute> = self
            .routes
            .iter()
            .filter(|r| !(r.carrier == DialCarrier::Lan && self.unrecorded.contains(&r.dial)))
            .map(|r| OutboxRoute {
                carrier: r.carrier.outbox(),
                dial: r.dial.clone(),
            })
            .collect();
        // Best effort: without the record the worker plans LAN from the book.
        let _ = record_object_routes(
            self.data_dir,
            message_id,
            &self.peer,
            self.choice,
            &routes,
            expires_at_ms,
            now_ms(),
        );
    }

    /// Record `message_id` for the worker and return the retry promise for its
    /// envelope, which expires at `expires_at_ms`.
    pub(crate) fn note(&self, message_id: &[u8; 16], expires_at_ms: u64) -> RetryNote {
        self.record(message_id, expires_at_ms);
        RetryNote {
            expires_at_ms: self.can_wait_until(message_id, expires_at_ms),
            copy_expires_at_ms: expires_at_ms,
            background: self.kicked(),
            custodians: Vec::new(),
            carry_first: None,
        }
    }

    /// Until when the message `message_id`, whose envelope expires at
    /// `expires_at_ms`, can still go out: that expiry, or with the long
    /// message horizon live (P5.8) its message's deadline, from its staged
    /// write time, as the worker parks it and seals it again until then.
    fn can_wait_until(&self, message_id: &[u8; 16], expires_at_ms: u64) -> u64 {
        if !raven_core::horizon::horizon_live_enabled() {
            return expires_at_ms;
        }
        raven_core::load_staged_outbound_body(self.data_dir, message_id)
            .ok()
            .flatten()
            .filter(|staged| staged.created_at_ms > 0)
            .map_or(expires_at_ms, |staged| {
                raven_core::horizon::message_deadline(staged.created_at_ms).max(expires_at_ms)
            })
    }
}

/// Ask raven-node's outbox to retry the objects to `peer` (or all) now.
/// `true` only when a worker accepted it.
pub(crate) fn outbox_kick(data_dir: &Path, peer: Option<&[u8; 32]>) -> bool {
    outbox_kick_with(data_dir, peer, false, false)
}

/// `raven outbox retry`: the kick that also lifts friend-custody parks.
pub(crate) fn outbox_retry_kick(data_dir: &Path, peer: Option<&[u8; 32]>) -> bool {
    outbox_kick_with(data_dir, peer, true, false)
}

/// `raven outbox hand-off`: the retry kick that also leaves the messages
/// with a friend now (Phase 3 P3.21).
pub(crate) fn outbox_hand_off_kick(data_dir: &Path, peer: Option<&[u8; 32]>) -> bool {
    outbox_kick_with(data_dir, peer, true, true)
}

fn outbox_kick_with(
    data_dir: &Path,
    peer: Option<&[u8; 32]>,
    retry: bool,
    custody_now: bool,
) -> bool {
    let req = IpcRequest::OutboxKick {
        v: IPC_VERSION,
        peer_pub_hex: peer.map(hex::encode),
        retry,
        custody_now,
    };
    matches!(
        super::ipc_client::ipc_request_timeout(data_dir, &req, OUTBOX_KICK_TIMEOUT),
        Ok(IpcResponse::Accepted { .. })
    )
}

/// Did an earlier message never leave this computer, as its route record
/// (read past its deadline too, `object_route_evidence`) tells? Queued
/// (`resend`): when it was handed to the queue while the peer could not be
/// reached (`unsent`, cutoff pack CP.6). Prepared: unless a contact read it
/// and refused it (`written`, review C-time-deadlines-1). No record: a
/// queued one was written, a prepared one was not.
fn never_left_computer(resend: bool, record: Option<&raven_core::outbox::RouteEvidence>) -> bool {
    if resend {
        record.is_some_and(|r| r.unsent)
    } else {
        !record.is_some_and(|r| r.written)
    }
}

/// When the sealed envelope `bytes` stops being valid (0 if unreadable).
fn envelope_expiry(bytes: &[u8]) -> u64 {
    Envelope::unpack(bytes).map(|e| e.expires_at).unwrap_or(0)
}

/// Attempts at a dial the peer shed at the handshake, and the first back-off
/// between them (doubling).
const PROBE_ATTEMPTS: u32 = 5;
const PROBE_BACKOFF: Duration = Duration::from_millis(150);

/// The daemon's text when the peer's listener closed the connection *during the
/// handshake*: it is at its connection limit (or not a RAVEN node), and nothing
/// of ours was sent on that connection. Over Tor a kept link may have taken
/// the frames before it: the error then says they may have gone
/// ([`raven_core::outbox::FRAMES_MAY_HAVE_GONE`]).
fn peer_shed_the_connection(err: &str) -> bool {
    err.contains("closed the connection during the handshake")
}

/// Run `attempt`, retrying (with doubling back-off plus a little jitter) while the
/// peer's listener sheds load. Only for dials, whose refusal *during the
/// handshake* proves the refused connection carried no frame: a burst of
/// concurrent `ash send`s all dial at once, and the listener's small per-source
/// handshake cap used to turn the overflow into "peer unreachable" or a queued
/// message. A try whose frames may have gone all the same (over Tor, a kept
/// link that took them before the fresh one was refused) is repeated too, as
/// the peer keeps one copy of a message, and the failure that ends the retries
/// then says the frames may have gone, whatever the last try says: the peer
/// may hold them. Any other error, and the last attempt's, is returned as is.
fn retry_while_peer_sheds_load<T>(
    attempts: u32,
    first_backoff: Duration,
    mut sleep: impl FnMut(Duration),
    mut attempt: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    use rand::Rng;
    use raven_core::outbox::{frames_may_have_gone, FRAMES_MAY_HAVE_GONE};
    let mut backoff = first_backoff;
    let mut n = 1;
    let mut went = false;
    loop {
        match attempt() {
            Err(e) if peer_shed_the_connection(&e) && n < attempts => {
                went |= frames_may_have_gone(&e);
                let jitter = rand::thread_rng().gen_range(0..=backoff.as_millis() as u64 / 2);
                sleep(backoff + Duration::from_millis(jitter));
                backoff *= 2;
                n += 1;
            }
            Err(e) if went && !frames_may_have_gone(&e) => {
                return Err(format!("{e}{FRAMES_MAY_HAVE_GONE}"))
            }
            other => return other,
        }
    }
}

/// The peer's cached (re-verified) certificate and the confirmed session with
/// it, if both exist. First contact has neither: the peer's RLB1 bundle is
/// needed to seal the PairInit, so it cannot be staged offline.
fn offline_send_target(
    data_dir: &Path,
    peer_pub: &[u8; 32],
) -> Result<Option<(DeviceCertificate, IndexedSessionRecordKey)>, String> {
    let Some(bundle) = load_cached_peer_bundle(data_dir, peer_pub)? else {
        return Ok(None);
    };
    if bundle.cert.user_ed_pub != *peer_pub && bundle.cert.device_ed_pub != *peer_pub {
        return Ok(None);
    }
    let Some(record_key) = session_for_new_message(data_dir, &bundle.cert.device_ed_pub)? else {
        return Ok(None);
    };
    Ok(Some((bundle.cert, record_key)))
}

/// The newest session a new message to `device` may be sealed under:
/// confirmed (and, with session reset live, not retired), and still live
/// [`raven_core::horizon::HORIZON_TARGET_MIN_REMAINING_MS`] from now (T10 4,
/// Tor messaging audit 2026-11: a message sealed in a session's last
/// minutes was refused once the link and the clocks took longer, and the
/// end has no margin of its own). A session about to end takes none: the
/// send sets up a new one, or the message waits for one.
fn session_for_new_message(
    data_dir: &Path,
    device: &[u8; 32],
) -> Result<Option<IndexedSessionRecordKey>, String> {
    let mut store = IndexedSessionStore::open(data_dir).map_err(|e| e.redacted_display())?;
    let live_until = now_ms().saturating_add(raven_core::horizon::HORIZON_TARGET_MIN_REMAINING_MS);
    let found = if session_reset_live_enabled() {
        store
            .find_sendable_sessions_for_peer_at(device, live_until)
            .map(|keys| keys.into_iter().next())
    } else {
        store.find_confirmed_session_for_peer_at(device, live_until)
    };
    found.map_err(|e| e.redacted_display())
}

/// Confirmed sessions with the contact exist, but every one was retired by a
/// session reset: nothing to queue a message under.
fn every_session_retired(data_dir: &Path, peer_pub: &[u8; 32]) -> bool {
    let Ok(Some(bundle)) = load_cached_peer_bundle(data_dir, peer_pub) else {
        return false;
    };
    let dev = bundle.cert.device_ed_pub;
    matches!(find_sendable_peer_session(data_dir, &dev), Ok(None))
        && matches!(find_confirmed_peer_session(data_dir, &dev), Ok(Some(_)))
}

/// The RLB1 probe could not reach the peer. With a confirmed session the send
/// path stages the message durably before dialing, so run it: the message is
/// then queued and retried on the next send. Without one, say plainly that
/// nothing was queued (a first message cannot wait for the peer to come online).
#[allow(clippy::too_many_arguments)]
fn send_when_peer_unreachable(
    data_dir: &Path,
    id: &Identity,
    registry: &DeviceRegistry,
    local_cert: &DeviceCertificate,
    peer: &str,
    peer_pub_hex: &str,
    peer_pub: &[u8; 32],
    text: &str,
    carrier: DialCarrier,
    probe_err: String,
    ctx: &SendCtx,
    handoff: &OutboxHandoff<'_>,
    lock: &SendLockHold<'_>,
) -> Result<(), String> {
    let (peer_cert, record_key) = match offline_send_target(data_dir, peer_pub) {
        Ok(Some(target)) => target,
        Ok(None) => {
            // The long message horizon: it waits for a new session instead.
            if let Some(parked) = park_new_message(
                data_dir, id, peer_pub, text, carrier, &probe_err, ctx, handoff,
            ) {
                return parked;
            }
            if session_reset_live_enabled() && every_session_retired(data_dir, peer_pub) {
                return Err(peer_reset_unreachable_text(ctx));
            }
            return Err(not_sent_text(ctx, &probe_err, true));
        }
        Err(e) => {
            return Err(not_sent_text(
                ctx,
                &format!("{probe_err}; cached peer state is unavailable: {e}"),
                false,
            ));
        }
    };
    // The probe just failed: stage (and keep ordering behind any earlier queued
    // message) without dialing a second time, so an asleep peer costs one
    // timeout, not two.
    send_indexed_text(
        data_dir,
        id,
        registry,
        local_cert,
        &record_key,
        text,
        peer,
        peer_pub_hex,
        &peer_cert,
        carrier,
        Some(&probe_err),
        ctx,
        handoff,
        lock,
        &mut SendReset::default(),
    )
}

/// A message that will only be queued (the contact cannot be reached): keep
/// room in the shared stage for sends to contacts that can be reached.
/// Measured as the stage measures itself (serialized entries), and fail
/// closed: a stage we cannot read has no known room.
fn offline_stage_room(data_dir: &Path, text: &str, ctx: &SendCtx) -> Result<(), String> {
    let staged = raven_core::list_staged_outbound_bodies(data_dir)
        .map_err(|e| not_sent_nothing_queued(ctx, &format!("outbound stage unreadable: {e}")))?;
    let bytes: usize = staged
        .iter()
        .map(|b| serde_json::to_vec(b).map_or(usize::MAX / 512, |v| v.len()))
        .sum::<usize>()
        + serde_json::to_vec(text).map_or(text.len() * 6, |v| v.len())
        + STAGE_ENTRY_OVERHEAD;
    if staged.len() >= OFFLINE_STAGE_MAX_ENTRIES || bytes > OFFLINE_STAGE_MAX_BYTES {
        return Err(offline_stage_full_text(ctx));
    }
    Ok(())
}

/// Messages to `recipient` that wait (prepared, queued or sent without an
/// ACK, and parked for the long message horizon), bounded by
/// [`MAX_QUEUED_PER_PEER`]. Agent payloads are raven-node's and not counted.
fn waiting_for_peer(
    data_dir: &Path,
    store: &IndexedSessionStore,
    recipient: &[u8; 32],
) -> Result<usize, String> {
    let app_rows = app_message_ids(data_dir, recipient);
    let queued = store
        .pending_endpoint_outbound_for_recipient(Some(recipient))
        .map_err(|e| e.redacted_display())?
        .into_iter()
        .chain(
            store
                .awaiting_ack_endpoint_outbound_for_recipient(Some(recipient))
                .map_err(|e| e.redacted_display())?,
        )
        .filter(|row| row.kind == EndpointOutboundKind::Message)
        .filter(|row| !worker_owned(data_dir, &app_rows, &row.message_id))
        .count();
    let parked = store
        .parked_for_recipient(recipient)
        .map_err(|e| e.redacted_display())?
        .len();
    Ok(queued + parked)
}

/// What a horizon re-seal or settle in this send did to the contact's parked
/// messages, in the send's words: those past their deadline ran out
/// (`previews`: their text, read before they went).
fn say_parked_settled(
    ctx: &SendCtx,
    previews: &HashMap<[u8; 16], String>,
    report: &raven_core::horizon::HorizonReport,
) {
    let preview = |mid: &[u8; 16]| previews.get(mid).cloned().unwrap_or_default();
    for (mid, never_sent) in &report.expired {
        if *never_sent {
            ctx.say_earlier_ran_out(&preview(mid));
        } else {
            ctx.say_earlier_failed(&preview(mid), EXPIRED_BEFORE_DELIVERY);
        }
    }
    for mid in &report.delivered {
        ctx.say_earlier_delivered(&preview(mid));
    }
}

/// A new secure connection's PairInit got no answer after the contact's
/// check answered (`e`: the dial's error, or no PairResponse among its
/// replies). Field test E3 round 2: Tor answered the check, the PairInit
/// over Tor then timed out, and the message was "NOT SENT ... It was not
/// kept" though the two had talked for hours (their connection had ended).
/// The friend's refusal is its answer: NOT SENT as before. Otherwise a
/// message to a contact that can wait (the long message horizon) is parked
/// as one whose check failed ([`park_new_message`]: raven-node's outbox
/// sets up the connection and sends it when it can), and over Tor its words
/// say that the friend answered (`ONION_CHECKED_THEN_LOST`), never that Tor
/// did not reach it.
#[allow(clippy::too_many_arguments)]
fn pair_init_lost(
    data_dir: &Path,
    id: &Identity,
    peer_pub: &[u8; 32],
    text: &str,
    carrier: DialCarrier,
    e: &str,
    ctx: &SendCtx,
    handoff: &OutboxHandoff<'_>,
) -> Result<(), String> {
    if is_peer_refusal(e) {
        return Err(not_sent_text(ctx, e, true));
    }
    let raw = if carrier == DialCarrier::Onion {
        format!("{ONION_CHECKED_THEN_LOST}: {e}")
    } else {
        e.to_string()
    };
    match park_new_message(data_dir, id, peer_pub, text, carrier, &raw, ctx, handoff) {
        Some(parked) => parked,
        None => Err(not_sent_text(ctx, e, true)),
    }
}

/// The text of each of `peer`'s parked messages (for [`say_parked_settled`]).
fn parked_previews(
    data_dir: &Path,
    store: &IndexedSessionStore,
    peer: &[u8; 32],
) -> HashMap<[u8; 16], String> {
    store
        .parked_for_recipient(peer)
        .unwrap_or_default()
        .into_iter()
        .map(|row| (row.message_id, staged_preview(data_dir, &row.message_id)))
        .collect()
}

/// The long message horizon (Phase 5a, P5.8): `text` to the contact
/// `peer_pub`, unreachable now and with no session to queue it under, is
/// parked until its deadline (`now + MESSAGE_HORIZON_MS`) instead of NOT
/// SENT: its body is staged with the zero sentinel binding
/// ([`raven_core::horizon::SENTINEL_BINDING`]: no sealed copy exists yet),
/// a parked row holds its deadline, and raven-node's outbox is kicked; it
/// (or the next send that reaches the contact) sets up a new session, then
/// seals it. Under the peer's send lock. `None`: not parked, the caller says
/// NOT SENT as before: the gate is closed, the key is no current contact
/// (nothing would ever plan a route to it), or its identity or lineage is
/// revoked. Parked rows count toward [`MAX_QUEUED_PER_PEER`].
#[allow(clippy::too_many_arguments)]
fn park_new_message(
    data_dir: &Path,
    id: &Identity,
    peer_pub: &[u8; 32],
    text: &str,
    carrier: DialCarrier,
    probe_err: &str,
    ctx: &SendCtx,
    handoff: &OutboxHandoff<'_>,
) -> Option<Result<(), String>> {
    let device = park_device(data_dir, peer_pub)?;
    Some(park_new_message_for(
        data_dir, id, &device, text, carrier, probe_err, ctx, handoff,
    ))
}

/// The device a message to `peer_pub` with no session to queue it under is
/// parked for ([`park_new_message`]): the contact's cached certificate's
/// (checked against the contact), else the contact's own key, a primary
/// device's. `None`: it cannot be parked: the long message horizon is off,
/// the key is no current contact, or its identity or lineage is revoked.
fn park_device(data_dir: &Path, peer_pub: &[u8; 32]) -> Option<[u8; 32]> {
    if !raven_core::horizon::horizon_live_enabled() {
        return None;
    }
    let bundle = load_cached_peer_bundle(data_dir, peer_pub)
        .ok()
        .flatten()
        .filter(|b| b.cert.user_ed_pub == *peer_pub || b.cert.device_ed_pub == *peer_pub);
    let device = bundle.as_ref().map_or(*peer_pub, |b| b.cert.device_ed_pub);
    if !matches!(
        raven_core::outbox::contact_admission(data_dir, &device),
        raven_core::outbox::ContactAdmission::Allowed(_)
    ) {
        return None;
    }
    let revoked = raven_core::device_sync::RevocationStore::load_checked(data_dir)
        .map(|r| r.identity_has_revocation(&device) || r.identity_has_revocation(peer_pub))
        .unwrap_or(true)
        || bundle
            .as_ref()
            .is_some_and(|b| peer_lineage_denied(data_dir, &b.cert).unwrap_or(true));
    (!revoked).then_some(device)
}

#[allow(clippy::too_many_arguments)]
fn park_new_message_for(
    data_dir: &Path,
    id: &Identity,
    device: &[u8; 32],
    text: &str,
    carrier: DialCarrier,
    probe_err: &str,
    ctx: &SendCtx,
    handoff: &OutboxHandoff<'_>,
) -> Result<(), String> {
    use rand::RngCore;
    use raven_core::horizon::{message_deadline, settle_parked, HorizonReport, SENTINEL_BINDING};
    let max_text = raven_core::lan_noise::MAX_LAN_ENDPOINT_TEXT;
    if text.len() > max_text {
        return Err(format!(
            "message too large for {} (max {} bytes)",
            carrier.label(),
            max_text
        ));
    }
    let now = now_ms();
    let mut store = IndexedSessionStore::open(data_dir).map_err(|e| e.redacted_display())?;
    // What already ran out goes first, so it neither counts nor waits.
    let previews = parked_previews(data_dir, &store, device);
    let mut settled = HorizonReport::default();
    settle_parked(data_dir, id, &mut store, device, now, &mut settled)
        .map_err(|e| not_sent_nothing_queued(ctx, &e))?;
    for mid in settled.finished() {
        let _ = clear_object_routes(data_dir, &[mid]);
    }
    say_parked_settled(ctx, &previews, &settled);
    let waiting = waiting_for_peer(data_dir, &store, device)?;
    if waiting >= MAX_QUEUED_PER_PEER {
        return Err(queue_full_text(ctx, waiting));
    }
    offline_stage_room(data_dir, text, ctx)?;
    // Lock and capacity held from here until the body is staged.
    let guard =
        raven_core::OutboundStageSendGuard::acquire(data_dir, text, now).map_err(|e| match e {
            raven_core::ChatHistoryError::TooLarge => {
                not_sent_nothing_queued(ctx, "outbound stage capacity exceeded")
            }
            other => not_sent_nothing_queued(ctx, &other.to_string()),
        })?;
    let mut mid = [0u8; 16];
    while mid == [0u8; 16] {
        rand::rngs::OsRng.fill_bytes(&mut mid);
    }
    let deadline = message_deadline(now);
    // The row first: a crash before the body is staged leaves a parked row
    // with no body, which the next horizon step gives up, never a stage
    // nothing would ever send.
    match store.park_outbound(device, &mid, None, now, deadline, now) {
        Ok(true) => {}
        Ok(false) => {
            return Err(not_sent_nothing_queued(
                ctx,
                "the message could not be parked",
            ))
        }
        Err(e) => return Err(not_sent_nothing_queued(ctx, &e.redacted_display())),
    }
    tell_own_id(&mid);
    if let Err(e) = raven_core::ensure_outbound_queued_history_under_send_guard(
        &guard,
        device,
        &SENTINEL_BINDING,
        &SENTINEL_BINDING,
        &mid,
        now,
        Some(text),
    ) {
        drop(guard);
        // The stage goes before the row, as it came after it: a crash in
        // between leaves a parked row with no body (given up by the next
        // step), never a sentinel stage with no row.
        let _ = raven_core::clear_staged_outbound_body(data_dir, &mid);
        let _ = store.give_up_parked(device, &mid);
        return Err(not_sent_nothing_queued(ctx, &e));
    }
    drop(guard);
    trace_delivery::trace_event(
        "ash/pair_init_lab.rs:park_new_message",
        "TRACE_HORIZON_PARKED",
        "PARKED",
        Some(&hex::encode(&mid[..4])),
        Some(carrier.label()),
    );
    // Never written by a carrier: if it runs out, it never left this
    // computer (CP.6). Recorded before the kick.
    handoff.record_own(&mid, deadline);
    let _ = raven_core::outbox::set_object_unsent(data_dir, &mid, true, now);
    let note = handoff.note_own(&mid, deadline);
    Err(parked_text(
        ctx,
        &format!(
            "{probe_err}; HORIZON_PARKED; mid={}…",
            hex::encode(&mid[..4])
        ),
        &quoted_preview(text),
        &note,
    ))
}

/// One line for a failed `ash send`. The outcomes differ, and one blanket
/// "send refused:" prefix misreported two of them:
/// - the text is **queued** locally (the carrier dial failed after staging):
///   `not delivered yet: ... queued locally ...`;
/// - the frames were **sent** and only the ACK is missing: `sent, delivery
///   unconfirmed ...` (the peer may already hold the message, so a script must not
///   read it as "not sent" and blindly send the text again);
/// - nothing of the message was queued: `NOT SENT: ...`, or the old
///   `send refused: ...` for text no sentence covers.
///
/// The send path already returns these sentences; this only turns text from
/// elsewhere into one (see `ext::friendly_send_error`, which takes the contact's
/// name for a more personal sentence).
pub(crate) fn send_failure_line(error: &str) -> String {
    friendly_send_error(error, "")
}

/// Why an earlier queued message was given up: it outlived its envelope validity
/// before it could be (re)delivered; the retry paths abandon it, and this says so.
const EXPIRED_BEFORE_DELIVERY: &str = "it expired before delivery was confirmed and was marked \
     expired (not delivered); send it again if you still need it";

/// Why a queued message was abandoned: it was sealed under a session the peer no
/// longer accepts while a newer confirmed session exists, so it can never be
/// delivered.
const SUPERSEDED_SESSION: &str = "it was sealed under an older connection that the other side \
     no longer accepts (a newer one exists) and was marked failed; send it again if you still \
     need it";

/// The daemon's error code for "the peer completed the handshake, took the
/// frames, and closed the connection without answering": a refusal it gave no
/// reason for (not a contact, no session with us, a session it no longer holds).
const PEER_REFUSED_CODE: &str = "_DIAL_PEER_CLOSED";

/// What `raven send` puts in place of [`PEER_REFUSED_CODE`] when a link closed
/// after its frames went out and that was no refusal: an earlier link of a
/// send's dial ([`dial_on_links`]), or a Tor try that a second try could not
/// get through after ([`dial_after_tor_check`]). The words raven-node gave
/// it stay ("the peer closed the connection ..."), so the apps read the code
/// first (ext.rs's `classify_cause`): a message that reads it did not go out
/// on that link, and the contact refused nothing.
pub(crate) const LINK_LOST_CODE: &str = "_DIAL_LINK_LOST";

fn is_peer_refusal(detail: &str) -> bool {
    detail.contains(PEER_REFUSED_CODE)
}

/// The new message was refused before anything of it was staged.
fn not_sent_nothing_queued(ctx: &SendCtx, detail: &str) -> String {
    if detail.starts_with("NOT SENT") {
        detail.to_string()
    } else {
        not_sent_text(ctx, detail, false)
    }
}

/// `"first words..."` of a message that is still staged for retry, so a line about
/// an earlier message shows the user's own words instead of a hex id. Empty once
/// the staged body is gone (or cannot be read).
fn staged_preview(data_dir: &Path, message_id: &[u8; 16]) -> String {
    raven_core::load_staged_outbound_body(data_dir, message_id)
        .ok()
        .flatten()
        .map(|staged| quoted_preview(&staged.body))
        .unwrap_or_default()
}

/// Whether a failed retry of a queued row proves the row can never be delivered:
/// the peer is reachable (the RLB1 probe worked), it refused the frames, and the
/// row is sealed under a session other than the one this send uses, i.e. one a
/// newer confirmed session has superseded. A row on the *current* session is
/// kept (the refusal may be transient, and a duplicate must stay deduplicated).
fn superseded_row_was_refused(
    peer_unreachable: Option<&str>,
    row_key: &IndexedSessionRecordKey,
    selected: &IndexedSessionRecordKey,
    detail: &str,
) -> bool {
    peer_unreachable.is_none() && row_key != selected && is_peer_refusal(detail)
}

/// Daemon parity (`load_session_bound_peer_cert`): revocation is decided
/// against the certificate bound into the confirmed session at PairInit, never
/// against whatever certificate the peer presents now (RLB1 reply or cache). A
/// holder of a revoked device key can re-certify the same key under a new
/// `device_id`, which a legacy `(user, device_id)` revocation record does not
/// match. Such a certificate never hashes to the session's remote digest, so it
/// is refused here, before any seal or dial, instead of the message being
/// delivered and only the ACK acceptance failing.
fn require_session_bound_peer_cert(
    peer_cert: &DeviceCertificate,
    bound_digest: &[u8; 32],
) -> Result<(), String> {
    let presented = raven_core::device_certificate_hash(peer_cert)
        .map_err(|e| format!("peer device cert hash: {e}"))?;
    if presented != *bound_digest {
        return Err(format!(
            "{}: the peer's certificate is not the one bound into the confirmed session \
             (renewed or re-certified); nothing was sent",
            raven_core::ATSAM_SESSION_REQUIRED
        ));
    }
    Ok(())
}

/// Daemon parity (`seal_app_payload_under_session`): never seal to, retry
/// toward or resend to a revoked peer lineage, and refuse a retired local one.
/// Only the session-bound peer certificate is evaluated
/// (`require_session_bound_peer_cert`). Undelivered messages for a revoked peer
/// are abandoned (marked failed) so they are not retried on every later send.
fn refuse_revoked_peer(
    data_dir: &Path,
    store: &mut IndexedSessionStore,
    local_cert: &DeviceCertificate,
    peer_cert: &DeviceCertificate,
    bound_digest: &[u8; 32],
) -> Result<(), String> {
    require_session_bound_peer_cert(peer_cert, bound_digest)?;
    let peer_revoked = peer_lineage_denied(data_dir, peer_cert)?;
    if peer_revoked {
        abandon_undelivered_to_peer(data_dir, store, &peer_cert.device_ed_pub)?;
    }
    raven_core::refuse_if_session_lineage_revoked(data_dir, local_cert, peer_cert).map_err(|e| {
        if peer_revoked {
            format!("{e}: peer device lineage is revoked; nothing was sent; any queued messages for it were abandoned")
        } else {
            e
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn send_indexed_text(
    data_dir: &Path,
    id: &Identity,
    registry: &DeviceRegistry,
    local_cert: &DeviceCertificate,
    record_key: &IndexedSessionRecordKey,
    text: &str,
    lan_dial: &str,
    peer_pub_hex: &str,
    peer_cert: &DeviceCertificate,
    carrier: DialCarrier,
    // `Some(reason)`: the peer is already known unreachable (failed RLB1 probe).
    // Stage and queue as usual but skip the network, failing with `reason`.
    peer_unreachable: Option<&str>,
    ctx: &SendCtx,
    // Where a message this send leaves undelivered goes: raven-node's outbox.
    handoff: &OutboxHandoff<'_>,
    // The friend's send lock: let go for each message dial (T13 b).
    lock: &SendLockHold<'_>,
    // Session reset: query a refusal once, restart once (see `SendReset`).
    reset: &mut SendReset,
) -> Result<(), String> {
    // LAN and Internet both carry each envelope as one Noise transport message.
    let max_text = raven_core::lan_noise::MAX_LAN_ENDPOINT_TEXT;
    if text.len() > max_text {
        return Err(format!(
            "message too large for {} (max {} bytes)",
            carrier.label(),
            max_text
        ));
    }
    let now = now_ms();
    let local_device = AuthorizedEndpointDevice::authorize(local_cert, id, registry, now)
        .map_err(|e| e.redacted_display())?;
    let mut store = IndexedSessionStore::open(data_dir).map_err(|e| e.redacted_display())?;
    // Before any retry, resend or seal: an existing confirmed session skips the
    // PairInit-time revocation check, so enforce it here, on the cert the
    // session is bound to.
    let bound_digest = store
        .remote_certificate_digest(record_key)
        .map_err(|e| e.redacted_display())?;
    refuse_revoked_peer(data_dir, &mut store, local_cert, peer_cert, &bound_digest)?;
    let session_expires = store
        .session_expires_at(record_key)
        .map_err(|e| e.redacted_display())?;
    // The shared validity policy (min(session end, now + 24 h)).
    let expires = envelope_expires_at(now, session_expires)?;
    let mut rng = rand::rngs::OsRng;
    let replies = std::cell::RefCell::new(Vec::<Vec<u8>>::new());
    // How the message dial's link travelled (`status delivered` says so).
    let dial_path = std::cell::Cell::new(None::<DeliveryPath>);
    let dial_err = std::cell::RefCell::new(None::<String>);
    let recipient = &peer_cert.device_ed_pub;
    // The friend's key as raven-node's log lines name it (D1 b).
    let note_peer = parse_pub_hex(peer_pub_hex).unwrap_or(*recipient);
    // The earlier rows this send dialled on links of their own (D1 b).
    let row_dials = std::cell::Cell::new(0usize);
    raven_core::reconcile_outbound_stage_history(data_dir)?;
    // Crash leftovers of a re-seal are repaired before any row is retried
    // (on every path, the unreachable one included).
    if session_reset_live_enabled() {
        let _ = raven_core::session_reset::reconcile_resealed_outbound(
            data_dir, id, &mut store, recipient, now,
        );
    }
    let session_id = store
        .session_id_for_record_key(record_key)
        .map_err(|e| e.redacted_display())?;
    // Compose text is only set for the *new* send. Retries reload body from the
    // protected outbound stage written before ChatHistory on the first dial attempt.
    let history_queue_text = std::cell::RefCell::new(None::<String>);
    let dial_session = std::cell::RefCell::new(session_id);
    let dial_expected_digest = std::cell::RefCell::new(None::<[u8; 32]>);
    // Held from capacity preflight until stage write succeeds; dropped before network.
    let stage_guard = std::cell::RefCell::new(None::<raven_core::OutboundStageSendGuard>);
    // Exact binding observed in the dial callback when handoff fails.
    let failed_binding = std::cell::RefCell::new(None::<([u8; 32], [u8; 32], [u8; 16])>);
    // True once the new message body is durably staged, i.e. a failed dial left
    // it queued for retry (a staging failure did not).
    let staged_for_retry = std::cell::Cell::new(false);
    // True when the staged object of the current dial was handed to the outbox
    // queue instead of a carrier (see the dial closure).
    let queued_offline = std::cell::Cell::new(false);
    // The link to the peer is down for the rest of this send: the probe failed
    // (`peer_unreachable`), or a dial failed at the transport. Every later
    // object of this send then goes to the outbox queue without a dial, in
    // order, instead of one timeout per queued message.
    let link_down = std::cell::RefCell::new(peer_unreachable.map(str::to_string));
    // This one object goes to the outbox queue without a dial (an earlier
    // prepared row whose own `--carrier` excludes this send's carrier): the
    // worker sends it over its own carrier, and its lane is free meanwhile.
    let handoff_only = std::cell::Cell::new(false);
    // The message id of the object the closure is handling (for `unsent`),
    // and when its envelope runs out.
    let dial_mid = std::cell::Cell::new(None::<[u8; 16]>);
    let dial_expiry = std::cell::Cell::new(0u64);
    // The exact Message bytes of the current dial (a session reset query
    // carries them when the peer refuses).
    let dial_bytes = std::cell::RefCell::new(None::<Vec<u8>>);
    // T1 (a), Tor messaging audit 2026-11: each earlier queued message went
    // out again on a link of its own before the new one (one Tor link per
    // message). Those on this send's session are collected instead (their
    // exact bytes, in order: `collect_only`) and go out on the new
    // message's dial, before it (`carry_batch`), as raven-node's outbox
    // puts several on one link.
    let batch = std::cell::RefCell::new(Vec::<Vec<u8>>::new());
    let collect_only = std::cell::Cell::new(false);
    let carry_batch = std::cell::Cell::new(false);
    let batch_dialled = std::cell::Cell::new(false);
    // The dial that carried them wrote their frames, or may have: it was
    // answered, the friend refused it, its link closed after the write, or
    // it failed once its frames began to go out.
    let batch_written = std::cell::Cell::new(false);
    // T1 (c): the current dial's Tor link closed after the write, on this
    // send's session: a lost link, not the friend refusing, but its frames
    // left this computer. Or the dial failed once its own frames began to
    // go out (raven-node's word, [`own_frames_may_have_gone`]): they may
    // have left it. Either way the friend may hold its object.
    let lost_after_write = std::cell::Cell::new(false);
    let mut dial = |digest: &[u8; 32], bytes: &[u8]| {
        lost_after_write.set(false);
        let oversize = bytes.len() > raven_core::lan_noise::MAX_TRANSPORT_PLAINTEXT;
        if oversize {
            *dial_err.borrow_mut() = Some(format!(
                "packed envelope exceeds {} transport limit",
                carrier.label()
            ));
            return Err(());
        }
        if let Some(expected) = *dial_expected_digest.borrow() {
            if expected != *digest {
                *dial_err.borrow_mut() = Some("outbound object digest mismatch".into());
                return Err(());
            }
        }
        if let Some(env) = raven_core::Envelope::unpack(bytes) {
            if env.env_type == raven_core::EnvType::Message as u8 {
                dial_mid.set(Some(env.message_id));
                dial_expiry.set(env.expires_at);
                *dial_bytes.borrow_mut() = Some(bytes.to_vec());
                let compose = history_queue_text.borrow();
                let session = *dial_session.borrow();
                *failed_binding.borrow_mut() = Some((session, *digest, env.message_id));
                if compose.is_some() {
                    // The new message (an earlier one's dial brings no
                    // text: its row is there since its own send), before
                    // its stage and its row are written.
                    tell_own_id(&env.message_id);
                }
                let stage_result = match stage_guard.borrow().as_ref() {
                    Some(guard) => raven_core::ensure_outbound_queued_history_under_send_guard(
                        guard,
                        &peer_cert.device_ed_pub,
                        &session,
                        digest,
                        &env.message_id,
                        now,
                        compose.as_deref(),
                    ),
                    None => raven_core::ensure_outbound_queued_history(
                        data_dir,
                        &peer_cert.device_ed_pub,
                        &session,
                        digest,
                        &env.message_id,
                        now,
                        compose.as_deref(),
                    ),
                };
                if let Err(e) = stage_result {
                    *dial_err.borrow_mut() = Some(e);
                    return Err(());
                }
                staged_for_retry.set(true);
                // Never hold BEGIN EXCLUSIVE across carrier dial (up to ~45s).
                let _ = stage_guard.borrow_mut().take();
                if compose.is_some() {
                    // The new message's route record, with its row and before
                    // its dial. Until 2026-11-15 only the end of the send
                    // wrote it, so a program that ended during the dial (iOS
                    // ending the app, a quit or a crash in the middle of a
                    // send) left a queued row without a record, and such a
                    // row is tried on the same network only: with a friend
                    // elsewhere it waited until its time ran out, although
                    // raven-node's outbox could have sent it over Tor, and a
                    // message the friend already had stayed "waiting" (seen
                    // on an iPhone on mobile data, the app ended 28 s into a
                    // burst). Routes only: friend custody is marked when the
                    // send ends as queued (`record_own`), and a delivered
                    // message's record is cleared below.
                    handoff.record(&env.message_id, env.expires_at);
                }
            }
        }
        if collect_only.get() {
            // It goes out with the new message, on its dial (T1 a).
            batch.borrow_mut().push(bytes.to_vec());
            return Ok(*digest);
        }
        let skip_dial = link_down.borrow().clone().or_else(|| {
            handoff_only
                .get()
                .then(|| "its own carrier choice excludes this one".to_string())
        });
        if let Some(reason) = skip_dial {
            *dial_err.borrow_mut() = Some(reason);
            if staged_for_retry.get() {
                // The body is durably staged and the sealed bytes are in the
                // store: hand the object to the outbox queue (raven-node resends
                // queued objects from those exact bytes until the ACK) instead
                // of leaving it prepared, which would block every later message
                // to this peer until it is delivered.
                queued_offline.set(true);
                return Ok(*digest);
            }
            return Err(());
        }
        // The earlier queued messages collected for it go first (T1 a).
        let carried: Vec<Vec<u8>> = if carry_batch.get() && !batch_dialled.get() {
            batch.borrow().clone()
        } else {
            Vec::new()
        };
        let with_batch = !carried.is_empty();
        let frames: Vec<Vec<u8>> = carried
            .into_iter()
            .chain(std::iter::once(bytes.to_vec()))
            .collect();
        let dial_once = || dial_on_links(data_dir, carrier, lan_dial, peer_pub_hex, &frames);
        let tor_checked = carrier == DialCarrier::Onion && peer_unreachable.is_none();
        if !carry_batch.get() {
            row_dials.set(row_dials.get() + 1);
        }
        let run = || {
            if tor_checked {
                dial_after_tor_check(ONION_SECOND_TRY_WITHIN, dial_once, &mut |l| {
                    send_note(&note_peer, &l)
                })
            } else {
                dial_once()
            }
        };
        // T13 (b): the new message's dial runs with the send lock let go
        // (its row is sealed and staged: another send retries it, at most,
        // and the store takes the first handoff). An earlier row's own dial
        // keeps it: another send's new message must not be sealed between
        // this loop and this send's own.
        let dialled = if carry_batch.get() {
            lock.around(|| {
                // Sealed, staged and the lock free: the engine's next send
                // to this friend may be sealed behind this one.
                tell_on_its_way(carrier == DialCarrier::Onion);
                run()
            })
        } else {
            run()
        };
        batch_dialled.set(batch_dialled.get() || with_batch);
        match dialled {
            Ok(reply) => {
                *replies.borrow_mut() = reply.frames;
                dial_path.set(reply.path);
                batch_written.set(batch_written.get() || with_batch);
                if let Some(mid) = dial_mid.get() {
                    let _ = raven_core::outbox::set_object_unsent(data_dir, &mid, false, now);
                }
                Ok(*digest)
            }
            Err(e) => {
                let closed = is_peer_refusal(&e);
                // T1 (c): over Tor a link that closed after the write, on
                // this send's session, is a lost link (its second try ran in
                // `dial_after_tor_check`), not the friend refusing; a row of
                // a superseded session keeps the refusal it was.
                let lost =
                    closed && carrier == DialCarrier::Onion && *dial_session.borrow() == session_id;
                let refused = closed && !lost;
                // It failed once its own frames began to go out, and before
                // their answers came: the link broke or ran out of time while
                // they went, or the friend's reply could not be read. Not the
                // friend refusing: the same as a lost link, its frames may
                // have left this computer (never said to have never left),
                // and it goes again (a copy that did arrive is answered as a
                // duplicate). The earlier rows on its dial may have gone out
                // with an earlier link of it too.
                let gone = !closed && own_frames_may_have_gone(&e);
                lost_after_write.set(lost || gone);
                batch_written
                    .set(batch_written.get() || (with_batch && (closed || some_frames_went(&e))));
                if lost || gone {
                    if let Some(mid) = dial_mid.get() {
                        let _ = raven_core::outbox::set_object_unsent(data_dir, &mid, false, now);
                    }
                }
                if refused {
                    // The peer took the frames, then refused them: written. A
                    // prepared row stays prepared, so its route record says
                    // so (made with this send's carrier choice when it has
                    // none): its expiry must not read "it never left this
                    // computer" (review C-time-deadlines-1).
                    if let Some(mid) = dial_mid.get() {
                        let _ = raven_core::outbox::set_object_unsent(data_dir, &mid, false, now);
                        handoff.record(&mid, dial_expiry.get());
                        let _ = raven_core::outbox::set_object_written(
                            data_dir,
                            &mid,
                            &peer_cert.device_ed_pub,
                            dial_expiry.get(),
                            now,
                        );
                    }
                } else {
                    *link_down.borrow_mut() = Some(e.clone());
                }
                *dial_err.borrow_mut() = Some(e);
                if staged_for_retry.get() && !refused {
                    // A transport failure (refused connection, timeout, reset):
                    // hand the staged object to the outbox queue as above, so a
                    // flaky link does not block the next message either. A
                    // peer that took the frames and refused them keeps the old
                    // path (it may not accept us at all).
                    queued_offline.set(true);
                    return Ok(*digest);
                }
                Err(())
            }
        }
    };
    // The long message horizon (P5.8): the contact's parked messages are
    // sealed again into this session first, under this send's lock, so this
    // message never overtakes them; they then go out below as queued rows,
    // in order. Best effort: what stays parked waits for raven-node.
    if raven_core::horizon::horizon_live_enabled() {
        let previews = parked_previews(data_dir, &store, recipient);
        if let Ok(report) = raven_core::horizon::reseal_parked_before_send(
            data_dir, id, &mut store, recipient, record_key, now,
        ) {
            let _ = clear_object_routes(data_dir, &report.finished());
            say_parked_settled(ctx, &previews, &report);
        }
    }
    // Earlier messages to this peer go first, in the order they were written
    // ([`in_write_order`]). When the probe already found the peer unreachable
    // they are not dialled again (that only adds a timeout), and one whose
    // dial fails at the transport goes back to the outbox queue: either way
    // they stay queued for raven-node's outbox and this message is queued
    // behind them, up to MAX_QUEUED_PER_PEER waiting messages per peer.
    let mut earlier: Vec<(raven_core::EndpointOutbound, bool)> = store
        .pending_endpoint_outbound_for_recipient(Some(recipient))
        .map_err(|e| e.redacted_display())?
        .into_iter()
        .map(|row| (row, false))
        .collect();
    earlier.extend(
        store
            .awaiting_ack_endpoint_outbound_for_recipient(Some(recipient))
            .map_err(|e| e.redacted_display())?
            .into_iter()
            .map(|row| (row, true)),
    );
    in_write_order(&mut earlier);
    // Each queued object's own route record (its `--carrier` choice and
    // routes): read once. Best effort, like the records themselves. Whether
    // it ever left this computer is read past its deadline too.
    let records = raven_core::outbox::object_route_records(data_dir, now).unwrap_or_default();
    let evidence = raven_core::outbox::object_route_evidence(data_dir, now).unwrap_or_default();
    // A restarted send whose own message was re-sealed: did it get through?
    let mut own_delivered = false;
    // Agent payloads (app channel) belong to raven-node's worker: never
    // dialled, abandoned or counted here (design §8.7).
    let app_rows = app_message_ids(data_dir, recipient);
    // The earlier rows collected for the new message's dial (T1 a), and
    // those left to raven-node's outbox without a dial.
    let mut batched: Vec<Batched> = Vec::new();
    let mut left_to_outbox = 0usize;
    for (earlier_row, resend) in earlier {
        if earlier_row.kind != EndpointOutboundKind::Message {
            continue;
        }
        if worker_owned(data_dir, &app_rows, &earlier_row.message_id) {
            continue;
        }
        // Held in a session the contact lost: the reset step re-seals it; it
        // never blocks this send (on any path, gate or not: the store refuses
        // to retry it anyway).
        if store
            .session_is_retired(&earlier_row.session_id)
            .unwrap_or(false)
        {
            continue;
        }
        let own = reset.own_mid == Some(earlier_row.message_id);
        let Some(row_key) = store
            .record_key_for_session_id(&earlier_row.session_id)
            .map_err(|e| e.redacted_display())?
        else {
            continue;
        };
        let preview = staged_preview(data_dir, &earlier_row.message_id);
        let note = || {
            handoff.note(
                &earlier_row.message_id,
                envelope_expiry(&earlier_row.immutable_envelope_bytes),
            )
        };
        // An ACK that came back another way (pushed by the peer's outbox, or
        // seen by raven-node) already delivered it: record that, never dial it.
        if outbound_already_delivered(
            &store,
            &earlier_row.session_id,
            &earlier_row.message_id,
            recipient,
        )? {
            record_outbound_delivered(
                data_dir,
                &mut store,
                recipient,
                &earlier_row.session_id,
                &earlier_row.message_id,
            )?;
            let _ = clear_object_routes(data_dir, &[earlier_row.message_id]);
            ctx.say_earlier_delivered(&preview);
            continue;
        }
        let expiry = envelope_expiry(&earlier_row.immutable_envelope_bytes);
        let record = records.get(&earlier_row.message_id);
        let never_left = never_left_computer(resend, evidence.get(&earlier_row.message_id));
        let say_expired = |ctx: &SendCtx| {
            if never_left {
                ctx.say_earlier_ran_out(&preview);
            } else {
                ctx.say_earlier_failed(&preview, EXPIRED_BEFORE_DELIVERY);
            }
        };
        if link_down.borrow().is_some() && expiry <= now {
            // Never deliverable any more: give it up instead of letting it
            // take a place in the queue (the store refuses to retry it), or
            // park it until its deadline (the long message horizon).
            match expire_row(
                data_dir,
                &mut store,
                &row_key,
                recipient,
                &earlier_row,
                never_left,
                now,
            )? {
                Some(GiveUp::Abandoned) => say_expired(ctx),
                Some(GiveUp::Delivered) => ctx.say_earlier_delivered(&preview),
                None => {}
            }
            continue;
        }
        if link_down.borrow().is_some() && resend {
            left_to_outbox += 1;
            // Queued, ahead of this message: raven-node's outbox retries it.
            // Do not `note()` it: the handoff kicks the worker once per send,
            // and that kick must come after this send's own message is in the
            // store. Only restore a lost route record (crash, failed write).
            if record.is_none() {
                handoff.record(&earlier_row.message_id, expiry);
            }
            continue;
        }
        // Never redial an object over a carrier its own `--carrier` excludes:
        // the worker plans it from its record. A queued one simply waits for
        // it; a prepared one is handed to the queue (no dial) so it does not
        // block this lane.
        let excluded = record.is_some_and(|r| !r.choice.allows(carrier.outbox()));
        if excluded && resend {
            left_to_outbox += 1;
            continue;
        }
        handoff_only.set(excluded);
        dial_mid.set(None);
        *dial_session.borrow_mut() = earlier_row.session_id;
        *dial_expected_digest.borrow_mut() = Some(earlier_row.object_digest);
        replies.borrow_mut().clear();
        // T1 (a): a row of this send's session goes out with the new
        // message, on its dial (16 frames a link, the links one after the
        // other: [`dial_on_links`]): a queued one as it is, a prepared one
        // handed to the queue first (another send's whose own dial runs, or
        // one the friend refused before), so no row takes a link of its own
        // under the send lock (T13 b).
        let batchable = !own && !excluded && row_key == *record_key && link_down.borrow().is_none();
        collect_only.set(batchable);
        let collected = batch.borrow().len();
        let result = if resend {
            store.resend_queued_endpoint_outbound(
                &row_key,
                &earlier_row.object_digest,
                &local_device,
                now,
                &mut dial,
            )
        } else {
            store.retry_endpoint_outbound(
                &row_key,
                &earlier_row.object_digest,
                &local_device,
                now,
                &mut dial,
            )
        };
        collect_only.set(false);
        match result {
            Ok(row) if batchable => {
                // Collected (or nothing to send: it is no longer awaiting
                // its ACK): it goes out with the new message.
                if batch.borrow().len() > collected {
                    batched.push(Batched {
                        message_id: row.message_id,
                        session_id: earlier_row.session_id,
                        preview: preview.clone(),
                        expiry,
                        recorded: record.is_some(),
                        never_written: !resend && never_left,
                    });
                }
                continue;
            }
            Ok(row) => {
                if queued_offline.replace(false) {
                    // Handed (back) to the outbox queue, nothing taken on the
                    // wire: it stays queued, ahead of this message. A prepared
                    // row no carrier ever wrote never left this computer: say
                    // so. One a contact read before (its record says it was
                    // written), or whose dial here failed once its frames
                    // began to go out, may have left it: never say so, as a
                    // queued row reads only this mark.
                    if !resend {
                        if record.is_none() {
                            handoff.record(&row.message_id, expiry);
                        }
                        let _ = raven_core::outbox::set_object_unsent(
                            data_dir,
                            &row.message_id,
                            never_left && !lost_after_write.get(),
                            now,
                        );
                    }
                    continue;
                }
                let frames = replies.borrow();
                if let Some(ack) = first_ack_frame(&frames) {
                    let ack = ack.to_vec();
                    drop(frames);
                    finish_outbound_delivered(
                        data_dir,
                        &mut store,
                        &row_key,
                        peer_cert,
                        &earlier_row.session_id,
                        &earlier_row.object_digest,
                        &row.message_id,
                        &ack,
                        now,
                        carrier.outbox(),
                    )
                    .map_err(|e| finish_failure_text(ctx, &e, &preview, &note()))?;
                    let _ = clear_object_routes(data_dir, &[row.message_id]);
                    if own {
                        own_delivered = true;
                        ctx.say_delivered(carrier.label(), dial_path.get(), &row.message_id);
                    } else {
                        ctx.say_earlier_delivered(&preview);
                    }
                } else if own {
                    return Err(unconfirmed_text(
                        ctx,
                        &format!(
                            "WAITING_FOR_ENDPOINT_ACK: no sealed ACK came back; mid={}…",
                            hex::encode(&row.message_id[..4])
                        ),
                        &quoted_preview(text),
                        &note(),
                    ));
                } else {
                    // Sent again, no ACK yet: the outbox keeps resending it,
                    // and it never holds the new message back (T1 b: it said
                    // NOT SENT, "has not confirmed it yet").
                    let _ = note();
                }
            }
            Err(raven_core::IndexedSessionStoreError::NotFound)
            | Err(raven_core::IndexedSessionStoreError::BindingConflict) => continue,
            Err(raven_core::IndexedSessionStoreError::EndpointNotCurrentlyValid) => {
                // Expired by its own clock: give it up. Otherwise the clock
                // moved (a step backwards): keep it, raven-node retries it.
                if envelope_expiry(&earlier_row.immutable_envelope_bytes) <= now {
                    match expire_row(
                        data_dir,
                        &mut store,
                        &row_key,
                        recipient,
                        &earlier_row,
                        never_left,
                        now,
                    )? {
                        Some(GiveUp::Abandoned) => say_expired(ctx),
                        Some(GiveUp::Delivered) => ctx.say_earlier_delivered(&preview),
                        None => {}
                    }
                    continue;
                }
                if resend {
                    continue;
                }
                return Err(earlier_undelivered_text(
                    ctx,
                    CLOCK_MOVED,
                    &preview,
                    &note(),
                ));
            }
            Err(e) => {
                let detail = dial_err
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| e.redacted_display());
                if raven_core::chat_history::is_not_a_friend_refusal(&detail) {
                    // A profile picture's offer staged for a contact who is
                    // a verified friend no longer (review of the follow-up,
                    // L1): it goes nowhere, and it never fails this send. A
                    // prepared one is handed to the queue without a dial, so
                    // it holds no lane; raven-node's outbox holds it as well
                    // until the next picture look withdraws it.
                    if !resend {
                        let _ = store.retry_endpoint_outbound(
                            &row_key,
                            &earlier_row.object_digest,
                            &local_device,
                            now,
                            &mut |d: &[u8; 32], _: &[u8]| Ok(*d),
                        );
                    }
                    // Its words describe this row only.
                    *dial_err.borrow_mut() = None;
                    continue;
                }
                if stage_or_body_handoff_failure(&detail) {
                    give_up_row(
                        data_dir,
                        &mut store,
                        &row_key,
                        recipient,
                        &earlier_row,
                        HISTORY_FAILED,
                    )?;
                    return Err(detail);
                }
                if reset.enabled && !reset.queried && is_peer_refusal(&detail) {
                    // The contact took the frames and closed: ask, once, whether
                    // it still holds that session.
                    reset.queried = true;
                    if query_retires_session(
                        data_dir,
                        id,
                        &local_cert.device_ed_pub,
                        recipient,
                        carrier,
                        lan_dial,
                        peer_pub_hex,
                        &mut store,
                        &earlier_row.immutable_envelope_bytes,
                    ) {
                        reset.restart = true;
                        return Err(detail);
                    }
                }
                if superseded_row_was_refused(peer_unreachable, &row_key, record_key, &detail) {
                    // Sealed under a session the (reachable) peer refuses while a
                    // newer one exists: it can never be accepted, and left alone it
                    // would block every later send until its envelope expires.
                    // With the long horizon on it waits instead (T10 4): parked,
                    // it is sealed again into a current session (the next
                    // send's, or raven-node's horizon step) until its deadline.
                    if let Ok(Some(_)) = raven_core::outbox::park_expired_message(
                        data_dir,
                        &mut store,
                        recipient,
                        &earlier_row.message_id,
                        Some(&earlier_row.session_id),
                        never_left,
                        now,
                    ) {
                        continue;
                    }
                    match give_up_row(
                        data_dir,
                        &mut store,
                        &row_key,
                        recipient,
                        &earlier_row,
                        HISTORY_FAILED,
                    )? {
                        GiveUp::Abandoned => ctx.say_earlier_failed(&preview, SUPERSEDED_SESSION),
                        GiveUp::Delivered => ctx.say_earlier_delivered(&preview),
                    }
                    continue;
                }
                if is_peer_refusal(&detail) {
                    // T1 (b): the friend refused it (it took the frames and
                    // closed). It never fails the new message (NOT SENT: "an
                    // earlier message ... is still undelivered"): it is handed
                    // to raven-node's outbox, a prepared one to the queue so
                    // it does not hold the lane, and the new message waits
                    // with it rather than being refused the same way.
                    if !resend {
                        let _ = store.retry_endpoint_outbound(
                            &row_key,
                            &earlier_row.object_digest,
                            &local_device,
                            now,
                            &mut |d: &[u8; 32], _: &[u8]| Ok(*d),
                        );
                    }
                    let _ = note();
                    *link_down.borrow_mut() = Some(detail);
                    continue;
                }
                return Err(earlier_undelivered_text(ctx, &detail, &preview, &note()));
            }
        }
    }
    // D1 (b): what this send did with the earlier messages, in counts.
    let mut said = Vec::new();
    if !batched.is_empty() {
        said.push(format!("{} with this message", batched.len()));
    }
    if row_dials.get() > 0 {
        said.push(format!("{} on links of their own", row_dials.get()));
    }
    if left_to_outbox > 0 {
        said.push(format!("{left_to_outbox} left to the outbox"));
    }
    if !said.is_empty() {
        send_note(
            &note_peer,
            &format!("earlier messages: {}", said.join(", ")),
        );
    }
    // The loops above ran the shared `dial` for *earlier* messages and left their
    // binding and staged flag behind. They describe someone else's message: reset
    // them so the new send's own dial is the only thing that can say "queued".
    // (A stale binding made a send that failed at key reservation report that its
    // text was queued under the *earlier* message's id; it was never staged.)
    *failed_binding.borrow_mut() = None;
    staged_for_retry.set(false);
    queued_offline.set(false);
    handoff_only.set(false);
    dial_mid.set(None);
    *dial_err.borrow_mut() = None;
    // The new message's dial carries the earlier rows collected above (T1
    // a); the ACKs among its replies that its own outcome went through.
    carry_batch.set(true);
    let handled_acks = std::cell::RefCell::new(Vec::<usize>::new());
    let outcome = (|| -> Result<(), String> {
        if let Some(mid) = reset.own_mid {
            // This text already went out above as its re-sealed copy: never seal
            // it a second time.
            if own_delivered {
                return Ok(());
            }
            return Err(queued_text(
                ctx,
                &format!(
                    "{}; mid={}…",
                    raven_core::session_reset::code::PEER_RESET,
                    hex::encode(&mid[..4])
                ),
                &quoted_preview(text),
                &handoff.note_own(&mid, expires),
            ));
        }
        // Whatever the loop above could not deliver still waits, ahead of this
        // message (parked ones too): bound how many may wait for one peer.
        // Those that go out on this message's dial, ahead of it, are not
        // counted (T1 a: the loop delivered them before it, one link each).
        let waiting = waiting_for_peer(data_dir, &store, recipient)?.saturating_sub(batched.len());
        if waiting >= MAX_QUEUED_PER_PEER {
            return Err(queue_full_text(ctx, waiting));
        }
        if link_down.borrow().is_some() {
            // This message will only be queued.
            offline_stage_room(data_dir, text, ctx)?;
        }
        *history_queue_text.borrow_mut() = Some(text.to_string());
        *dial_session.borrow_mut() = session_id;
        *dial_expected_digest.borrow_mut() = None;
        // Lock+capacity held until stage write inside dial (or send fails).
        *stage_guard.borrow_mut() = Some(
            raven_core::OutboundStageSendGuard::acquire(data_dir, text, now).map_err(
                |e| match e {
                    raven_core::ChatHistoryError::TooLarge => {
                        "outbound stage capacity exceeded".to_string()
                    }
                    other => other.to_string(),
                },
            )?,
        );
        let outbound = match store.send_message_envelope(
            record_key,
            text,
            &local_device,
            now,
            expires,
            now,
            &mut rng,
            &mut dial,
        ) {
            Ok(row) => {
                let _ = stage_guard.borrow_mut().take();
                row
            }
            Err(e) => {
                let detail = dial_err
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| e.redacted_display());
                let binding = failed_binding.borrow_mut().take();
                let _ = stage_guard.borrow_mut().take();
                // A binding that was prepared but never staged means the staging step
                // itself failed (chat history unreadable, Keychain denied, history locked,
                // ...). The body and the reserved outbound row may be half-written, and a
                // row left pending would be delivered silently by the NEXT send, so a user
                // who retypes the text as advised would send it twice. Abandon it, so that
                // "nothing was queued" is true.
                if stage_or_body_handoff_failure(&detail)
                    || (binding.is_some() && !staged_for_retry.get())
                {
                    if let Some((sid, digest, mid)) = binding {
                        match abandon_prepared_binding(
                            data_dir,
                            &mut store,
                            &peer_cert.device_ed_pub,
                            &sid,
                            &digest,
                            &mid,
                        ) {
                            Ok(()) => {}
                            // The stage refused a profile picture's offer
                            // and wrote no history row, so marking one
                            // failed fails after the row was dropped: the
                            // refusal's own words are what the caller is
                            // told (the picture pass reads them; review of
                            // the follow-up, L2).
                            Err(e)
                                if raven_core::chat_history::is_not_a_friend_refusal(&detail)
                                    && e.starts_with("chat history row missing") => {}
                            Err(e) => return Err(e),
                        }
                        // Nothing is queued: no record of it either.
                        let _ = clear_object_routes(data_dir, &[mid]);
                    }
                    return Err(detail);
                }
                if let (true, false, Some((_, _, mid)), Some(bytes)) = (
                    reset.enabled,
                    reset.queried,
                    binding,
                    dial_bytes.borrow().clone(),
                ) {
                    if staged_for_retry.get() && is_peer_refusal(&detail) {
                        reset.queried = true;
                        if query_retires_session(
                            data_dir,
                            id,
                            &local_cert.device_ed_pub,
                            recipient,
                            carrier,
                            lan_dial,
                            peer_pub_hex,
                            &mut store,
                            &bytes,
                        ) {
                            reset.restart = true;
                            reset.own_mid = Some(mid);
                            return Err(detail);
                        }
                    }
                }
                return Err(match binding {
                    // Only this call's own dial can have staged this message.
                    Some((_, _, mid)) if staged_for_retry.get() => queued_text(
                        ctx,
                        &format!("{detail}; mid={}…", hex::encode(&mid[..4])),
                        &quoted_preview(text),
                        &handoff.note_own(&mid, expires),
                    ),
                    _ => not_sent_nothing_queued(ctx, &detail),
                });
            }
        };

        let mid = hex::encode(&outbound.message_id[..4]);
        if queued_offline.get() {
            // Nothing went on the wire: queued for raven-node's outbox, behind any
            // earlier message to this peer. Marked unsent before the kick, so the
            // worker never lists it as sent.
            let detail = dial_err.borrow().clone().unwrap_or_default();
            handoff.record_own(&outbound.message_id, expires);
            // A Tor link that closed after the write (T1 c) did write it, and
            // a dial that failed once its frames began to go out may have.
            let _ = raven_core::outbox::set_object_unsent(
                data_dir,
                &outbound.message_id,
                !lost_after_write.get(),
                now,
            );
            let raw = format!("{detail}; mid={mid}…");
            let retry = handoff.note_own(&outbound.message_id, expires);
            // Not "they did not answer": its own dial got through to them
            // and broke while its frames went out (a refusal keeps its own
            // words, T1 c).
            return Err(if lost_after_write.get() && !is_peer_refusal(&detail) {
                may_have_arrived_text(ctx, &raw, &quoted_preview(text), &retry)
            } else {
                queued_text(ctx, &raw, &quoted_preview(text), &retry)
            });
        }
        trace_delivery::trace_event(
            "ash/pair_init_lab.rs:send_indexed_text",
            "TRACE_INDEXED_MESSAGE_DIALED",
            "WAITING_FOR_ENDPOINT_ACK",
            Some(&mid),
            Some(carrier.label()),
        );
        // Its own ACK among those that came back: the earlier messages on its
        // dial (T1 a) have theirs, each recorded for its own message
        // (`ACK_FOR_ANOTHER_MESSAGE`); only a verified ACK that names it says
        // "delivered".
        let acks: Vec<Vec<u8>> = ack_frames(&replies.borrow())
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        let mut failure = None;
        let mut acked = false;
        for (i, ack) in acks.iter().enumerate() {
            handled_acks.borrow_mut().push(i);
            match finish_outbound_delivered(
                data_dir,
                &mut store,
                record_key,
                peer_cert,
                &session_id,
                &outbound.object_digest,
                &outbound.message_id,
                ack,
                now,
                carrier.outbox(),
            ) {
                Ok(()) => {
                    acked = true;
                    break;
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        if acked {
            // Only a verified ACK gets here: "delivered" means the receiver confirmed.
            // Its route record (written with its row, before the dial) has done its work.
            let _ = clear_object_routes(data_dir, &[outbound.message_id]);
            ctx.say_delivered(carrier.label(), dial_path.get(), &outbound.message_id);
            trace_delivery::trace_event(
                "ash/pair_init_lab.rs:send_indexed_text",
                "TRACE_ENDPOINT_ACK_ACCEPTED",
                "DELIVERED",
                Some(&mid),
                Some("accept_ack_envelope"),
            );
            return Ok(());
        }
        match failure {
            // Its dial carried no earlier message: the one ACK that came back
            // was its own, and what went wrong with it says so.
            Some(e) if batched.is_empty() => Err(finish_failure_text(
                ctx,
                &e,
                &quoted_preview(text),
                &handoff.note_own(&outbound.message_id, expires),
            )),
            _ => Err(unconfirmed_text(
                ctx,
                &format!("WAITING_FOR_ENDPOINT_ACK: no sealed ACK came back; mid={mid}…"),
                &quoted_preview(text),
                &handoff.note_own(&outbound.message_id, expires),
            )),
        }
    })();
    finish_batch(BatchEnd {
        data_dir,
        store: &mut store,
        record_key,
        peer_cert,
        session_id: &session_id,
        carrier,
        ctx,
        handoff,
        rows: &batched,
        // The new message's dial did not carry them (it was refused before
        // it, or never sealed): they go on a link of their own, unless the
        // link is down.
        dial: (!batched.is_empty() && !batch_dialled.get() && link_down.borrow().is_none()).then(
            || {
                let frames = batch.borrow().clone();
                let dial_once =
                    || dial_on_links(data_dir, carrier, lan_dial, peer_pub_hex, &frames);
                let tor_checked = carrier == DialCarrier::Onion && peer_unreachable.is_none();
                lock.around(|| {
                    if tor_checked {
                        dial_after_tor_check(ONION_SECOND_TRY_WITHIN, dial_once, &mut |l| {
                            send_note(&note_peer, &l)
                        })
                    } else {
                        dial_once()
                    }
                })
            },
        ),
        replies: &replies.borrow(),
        handled: &handled_acks.borrow(),
        written: batch_written.get(),
        dialled: batch_dialled.get(),
        now,
    });
    outcome
}

/// A send's earlier rows in the order their messages were written, as
/// raven-node's outbox orders the objects of a dial: within a session the
/// ratchet index is that order, and sessions go by their first row's
/// creation time. The store lists the prepared rows and those written without
/// an answer apart, and the prepared ones stood first here. While a send
/// had the friend to itself until its answer that did no harm: a row
/// written without an answer was at the friend already. Since a friend's
/// sends go one behind the other over Tor (2026-11-16), a prepared row may
/// be the newer one: the message on its way, behind one whose link closed
/// before the friend read it. Taken first, it reached the friend before the
/// older one (a burst whose link dropped arrived as 1, 3, 2, 4, 5).
fn in_write_order(rows: &mut [(raven_core::EndpointOutbound, bool)]) {
    let created = |row: &raven_core::EndpointOutbound| {
        raven_core::Envelope::unpack(&row.immutable_envelope_bytes).map_or(0, |e| e.created_at)
    };
    let mut first: HashMap<[u8; 32], u64> = HashMap::new();
    for (row, _) in rows.iter() {
        let at = created(row);
        let start = first.entry(row.session_id).or_insert(at);
        *start = (*start).min(at);
    }
    rows.sort_by_key(|(row, _)| (first[&row.session_id], row.session_id, row.ratchet_index));
}

/// Frames on one link of a send's dial (T1 a): raven-node's outbox cap on
/// one link.
const SEND_DIAL_FRAMES: usize = 16;
/// And at most this many bytes of them: the link's IPC request (base64)
/// stays inside [`raven_core::ipc::MAX_IPC_FRAME`], and one frame at its
/// largest ([`raven_core::lan_noise::MAX_TRANSPORT_PLAINTEXT`]) fits alone.
const SEND_DIAL_BYTES: usize = 160 * 1024;
const _: () = assert!(SEND_DIAL_BYTES >= raven_core::lan_noise::MAX_TRANSPORT_PLAINTEXT);

/// The links a send's `frames` go on (T1 a): consecutive ranges, in order,
/// each with at most [`SEND_DIAL_FRAMES`] frames and [`SEND_DIAL_BYTES`]
/// bytes (one frame alone always fits).
fn dial_chunks(frames: &[Vec<u8>]) -> Vec<std::ops::Range<usize>> {
    let mut chunks = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (i, frame) in frames.iter().enumerate() {
        if i > start && (i - start == SEND_DIAL_FRAMES || bytes + frame.len() > SEND_DIAL_BYTES) {
            chunks.push(start..i);
            (start, bytes) = (i, 0);
        }
        bytes += frame.len();
    }
    if start < frames.len() {
        chunks.push(start..frames.len());
    }
    chunks
}

/// [`ipc_carrier_dial_reply_patient`] of `frames` over [`dial_chunks`]'
/// links, one after the other: their replies together, and the last link's
/// path. A link before the last that fails ends it: the frames after it did
/// not go out, so its error is told as a lost link, never as a refusal of
/// them (`_DIAL_PEER_CLOSED` would mark the last ones written). A link after
/// the first that fails, the last one too, says the links before it went out
/// ([`EARLIER_LINKS_WENT`]): their replies are not told, and the rows they
/// carried may be on the friend's computer.
fn dial_on_links(
    data_dir: &Path,
    carrier: DialCarrier,
    dial: &str,
    peer_pub_hex: &str,
    frames: &[Vec<u8>],
) -> Result<DialReply, String> {
    let chunks = dial_chunks(frames);
    let mut all = DialReply {
        frames: Vec::new(),
        path: None,
    };
    for (k, range) in chunks.iter().enumerate() {
        match ipc_carrier_dial_reply_patient(
            data_dir,
            carrier,
            dial,
            peer_pub_hex,
            &frames[range.clone()],
        ) {
            Ok(reply) => {
                all.frames.extend(reply.frames);
                all.path = reply.path;
            }
            Err(e) => {
                let e = if k > 0 {
                    format!("{e} {EARLIER_LINKS_WENT}")
                } else {
                    e
                };
                if k + 1 == chunks.len() {
                    return Err(e);
                }
                return Err(format!(
                    "{} {EARLIER_LINK_FAILED}",
                    e.replace(PEER_REFUSED_CODE, LINK_LOST_CODE)
                ));
            }
        }
    }
    Ok(all)
}

/// What [`dial_on_links`] says of a failure of a link after the first: the
/// links before it went out and were answered, so the rows they carried may
/// be on the friend's computer ([`some_frames_went`]), although their
/// answers are not told. Never raven-node's word for frames that may have
/// gone ([`raven_core::outbox::frames_may_have_gone`]): the dial's own
/// object goes on its last link.
const EARLIER_LINKS_WENT: &str = "(the links of this send before this one went out)";

/// Whether any frame of a failed dial may be on the friend's computer: its
/// failing link's frames went out, or may have, or an earlier link of it
/// went out ([`EARLIER_LINKS_WENT`]). The rows it carried may have left
/// this computer.
fn some_frames_went(error: &str) -> bool {
    raven_core::outbox::frames_may_have_gone(error) || error.contains(EARLIER_LINKS_WENT)
}

/// What [`dial_on_links`] says of a failure of an earlier link of a send:
/// the frames after it, the dial's own (last) one among them, did not go
/// out.
const EARLIER_LINK_FAILED: &str =
    "(an earlier link of this send; the frames after it did not go out)";

/// Whether a send's dial failed once its own frames began to go out, and
/// before their answers came (raven-node's word for it,
/// [`raven_core::outbox::frames_may_have_gone`]): the friend may hold the
/// object it dialled. Not when an earlier link of the dial failed
/// ([`EARLIER_LINK_FAILED`]): that one may have carried earlier rows, never
/// the object itself, which goes last.
fn own_frames_may_have_gone(error: &str) -> bool {
    raven_core::outbox::frames_may_have_gone(error) && !error.contains(EARLIER_LINK_FAILED)
}

/// How much of a failed dial may have reached the friend, by its error: 2
/// when its own frames went out, or may have ([`own_frames_may_have_gone`]:
/// the object it dialled, and the rows on its earlier links), 1 when only
/// an earlier link's did ([`some_frames_went`]: rows batched before the
/// object), 0 when nothing went out.
fn frames_reach(error: &str) -> u8 {
    if own_frames_may_have_gone(error) {
        2
    } else if some_frames_went(error) {
        1
    } else {
        0
    }
}

/// An earlier queued message collected for the new message's dial (T1 a).
struct Batched {
    message_id: [u8; 16],
    session_id: [u8; 32],
    preview: String,
    expiry: u64,
    /// Its route record was there (else it is written again).
    recorded: bool,
    /// A prepared row no carrier ever wrote, handed to the queue to ride
    /// the dial: should no dial take it, it never left this computer.
    never_written: bool,
}

/// What [`finish_batch`] needs: the store, the send's session and words,
/// and how the earlier rows' dial went.
struct BatchEnd<'a, 'h> {
    data_dir: &'a Path,
    store: &'a mut IndexedSessionStore,
    record_key: &'a IndexedSessionRecordKey,
    peer_cert: &'a DeviceCertificate,
    session_id: &'a [u8; 32],
    carrier: DialCarrier,
    ctx: &'a SendCtx,
    handoff: &'a OutboxHandoff<'h>,
    rows: &'a [Batched],
    /// Their own dial, when the new message's did not carry them.
    dial: Option<Result<DialReply, String>>,
    /// The new message's dial's replies, and which of its ACKs the new
    /// message's outcome went through already.
    replies: &'a [Vec<u8>],
    handled: &'a [usize],
    /// The new message's dial carried them and wrote them.
    written: bool,
    dialled: bool,
    now: u64,
}

/// The earlier rows that went out on the new message's dial (T1 a), or on
/// their own: each one whose ACK came back is delivered (said once), and
/// each one still waiting is handed to raven-node's outbox, which sends it
/// again until its ACK. None of them changes the new message's outcome
/// (T1 b).
fn finish_batch(end: BatchEnd<'_, '_>) {
    if end.rows.is_empty() {
        return;
    }
    let recipient = &end.peer_cert.device_ed_pub;
    let (replies, handled, written, dialled): (Vec<Vec<u8>>, &[usize], bool, bool) = match end.dial
    {
        Some(Ok(reply)) => (reply.frames, &[], true, true),
        // Refused once taken, or failed once its frames began to go out, or
        // after an earlier link of it went out: the friend may hold them.
        Some(Err(e)) => (
            Vec::new(),
            &[],
            is_peer_refusal(&e) || some_frames_went(&e),
            true,
        ),
        None => (end.replies.to_vec(), end.handled, end.written, end.dialled),
    };
    for (i, ack) in ack_frames(&replies).into_iter().enumerate() {
        if handled.contains(&i) {
            continue;
        }
        if let Ok(mid) = accept_sealed_ack(
            end.data_dir,
            end.store,
            end.record_key,
            end.peer_cert,
            ack,
            end.carrier.outbox(),
        ) {
            let _ =
                record_outbound_delivered(end.data_dir, end.store, recipient, end.session_id, &mid);
        }
    }
    for row in end.rows {
        let delivered =
            outbound_already_delivered(end.store, &row.session_id, &row.message_id, recipient)
                .unwrap_or(false);
        if delivered {
            let _ = clear_object_routes(end.data_dir, &[row.message_id]);
            end.ctx.say_earlier_delivered(&row.preview);
            continue;
        }
        if written {
            let _ = raven_core::outbox::set_object_unsent(
                end.data_dir,
                &row.message_id,
                false,
                end.now,
            );
        }
        if dialled {
            // Sent again, no ACK yet: the outbox keeps resending it.
            let _ = end.handoff.note(&row.message_id, row.expiry);
        } else {
            if !row.recorded {
                end.handoff.record(&row.message_id, row.expiry);
            }
            if row.never_written {
                let _ = raven_core::outbox::set_object_unsent(
                    end.data_dir,
                    &row.message_id,
                    true,
                    end.now,
                );
            }
        }
    }
}

/// The detail of an earlier message the store refuses although its envelope
/// has not expired: the computer's clock moved back past its creation time.
const CLOCK_MOVED: &str = "ENDPOINT_NOT_CURRENTLY_VALID: the earlier message is dated ahead of \
     this computer's clock (did the clock change?); it is kept, not given up, and raven-node \
     tries it again";

/// [`give_up_outbound`] for one outbox row; its route record goes too.
fn give_up_row(
    data_dir: &Path,
    store: &mut IndexedSessionStore,
    key: &IndexedSessionRecordKey,
    peer: &[u8; 32],
    row: &raven_core::EndpointOutbound,
    delivery: &str,
) -> Result<GiveUp, String> {
    let outcome = give_up_outbound(
        data_dir,
        store,
        key,
        peer,
        &row.session_id,
        &row.object_digest,
        &row.message_id,
        delivery,
    )?;
    let _ = clear_object_routes(data_dir, &[row.message_id]);
    Ok(outcome)
}

/// An earlier message whose envelope expired: given up as before (its route
/// record cleared), or, with the long message horizon on and before its
/// deadline, parked for raven-node's outbox to seal again into a new
/// session (`None`: it waits, its route record kept). `never_left`: no
/// carrier ever wrote it.
fn expire_row(
    data_dir: &Path,
    store: &mut IndexedSessionStore,
    key: &IndexedSessionRecordKey,
    peer: &[u8; 32],
    row: &raven_core::EndpointOutbound,
    never_left: bool,
    now: u64,
) -> Result<Option<GiveUp>, String> {
    match park_or_give_up_expired(
        data_dir,
        store,
        key,
        peer,
        &row.session_id,
        &row.object_digest,
        &row.message_id,
        never_left,
        now,
    )? {
        ExpiredMessage::Parked { .. } => Ok(None),
        ExpiredMessage::GaveUp(outcome) => {
            let _ = clear_object_routes(data_dir, &[row.message_id]);
            Ok(Some(outcome))
        }
    }
}

fn stage_or_body_handoff_failure(detail: &str) -> bool {
    detail.contains("outbound body unavailable")
        || detail.contains("binding mismatch")
        || detail.contains("outbound stage capacity exceeded")
}

fn abandon_prepared_binding(
    data_dir: &Path,
    store: &mut IndexedSessionStore,
    peer_pub: &[u8; 32],
    session_id: &[u8; 32],
    object_digest: &[u8; 32],
    message_id: &[u8; 16],
) -> Result<(), String> {
    let Some(pending_key) = store
        .record_key_for_session_id(session_id)
        .map_err(|e| e.redacted_display())?
    else {
        return Ok(());
    };
    let pending = store
        .pending_endpoint_outbound_for_recipient(Some(peer_pub))
        .map_err(|e| e.redacted_display())?
        .into_iter()
        .find(|row| {
            row.kind == EndpointOutboundKind::Message
                && row.session_id == *session_id
                && row.object_digest == *object_digest
                && row.message_id == *message_id
        });
    let Some(pending) = pending else {
        return Ok(());
    };
    give_up_row(
        data_dir,
        store,
        &pending_key,
        peer_pub,
        &pending,
        HISTORY_FAILED,
    )?;
    Ok(())
}

/// How a failure of [`finish_outbound_delivered`] is told: an ACK for another
/// message leaves this one unconfirmed; anything else happened after the peer
/// acknowledged this message, so it must not be retyped.
fn finish_failure_text(ctx: &SendCtx, raw: &str, preview: &str, retry: &RetryNote) -> String {
    if raw.starts_with(ACK_FOR_ANOTHER_MESSAGE) {
        unconfirmed_text(ctx, raw, preview, retry)
    } else {
        recorded_locally_failed_text(ctx, raw, preview, retry)
    }
}

pub fn export_lab_device_cert(data_dir: &Path, id: &Identity) -> Result<(), String> {
    let (cert, _) = ensure_local_device_cert(data_dir, id)?;
    let path = data_dir.join("lab_device_cert.json");
    let json = serde_json::to_string_pretty(&cert).map_err(|e| e.to_string())?;
    raven_core::atomic_write_private(&path, json.as_bytes())?;
    println!(
        "{C_BOLD}lab device cert{C_RESET} → {} (give peer; map key = your pub_hex)",
        path.display()
    );
    println!(
        "{C_DIM}peer_device_certs.json entry key{C_RESET} {}",
        hex::encode(id.public_key_bytes())
    );
    Ok(())
}

/// Decode an already-sealed RavenEnvelopeV1. Does not seal (O6 M3 lab).
pub fn decode_already_sealed_envelope_b64(envelope_b64: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let raw = envelope_b64.trim();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw))
        .map_err(|e| format!("envelope_b64: {e}"))?;
    if Envelope::unpack(&bytes).is_none() {
        return Err("not a packed RavenEnvelopeV1 (already-sealed LanDial only)".into());
    }
    if bytes.len() < 4 || &bytes[..4] != b"RVN1" {
        return Err("envelope magic is not RVN1 (already-sealed LanDial only)".into());
    }
    Ok(bytes)
}

/// Forward an already-sealed RavenEnvelopeV1 over LanDial. Lab-only. Not WAN.
pub fn lan_dial_already_sealed(
    data_dir: &Path,
    lan_dial: &str,
    expected_pub_hex: &str,
    envelope: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
    if Envelope::unpack(envelope).is_none() || envelope.len() < 4 || &envelope[..4] != b"RVN1" {
        return Err("not a packed RavenEnvelopeV1 (already-sealed LanDial only)".into());
    }
    ipc_carrier_dial(
        data_dir,
        DialCarrier::Lan,
        lan_dial,
        expected_pub_hex,
        &[envelope.to_vec()],
    )
}

/// Friend custody frames (RFC1) to a custodian over LanDial, through this
/// profile's raven-node, which takes them only in a lab run. Lab-only (`ash
/// lab custody-deposit`). Not WAN.
pub fn lan_dial_custody_frames(
    data_dir: &Path,
    lan_dial: &str,
    expected_pub_hex: &str,
    frames: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    if frames.is_empty()
        || !frames
            .iter()
            .all(|f| raven_core::friend_custody::is_rfc1(f))
    {
        return Err("not friend custody frames (RFC1 only)".into());
    }
    ipc_carrier_dial(
        data_dir,
        DialCarrier::Lan,
        lan_dial,
        expected_pub_hex,
        frames,
    )
}

/// `ash lab import-peer-cert`: Test A lab only (debug + `RAVEN_LAB_TEST_A=1`).
/// The live LAN path learns certs from RLB1 on the socket instead.
pub fn import_peer_device_cert(
    data_dir: &Path,
    peer_pub_hex: &str,
    cert_json_path: &Path,
) -> Result<(), String> {
    if !raven_core::pair_init::lab_test_a_enabled() {
        return Err(
            "lab import-peer-cert requires a debug build with RAVEN_LAB_TEST_A=1 \
             (live LAN pairing learns the peer cert from RLB1)"
                .into(),
        );
    }
    let peer = parse_pub_hex(peer_pub_hex)?;
    let raw = std::fs::read_to_string(cert_json_path).map_err(|e| e.to_string())?;
    let cert: DeviceCertificate =
        serde_json::from_str(&raw).map_err(|e| format!("cert json: {e}"))?;
    verify_imported_peer_cert(&cert, &peer, now_ms())?;
    cache_peer_cert(data_dir, &peer, &cert)?;
    println!(
        "{C_GREEN}peer cert cached{C_RESET} for {}",
        hex::encode(peer)
    );
    Ok(())
}

/// Signature + validity window + key binding for a hand-imported device cert.
fn verify_imported_peer_cert(
    cert: &DeviceCertificate,
    peer: &[u8; 32],
    now: u64,
) -> Result<(), String> {
    if cert.user_ed_pub != *peer && cert.device_ed_pub != *peer {
        return Err("cert does not match peer_pub_hex".into());
    }
    cert.verify(now)?;
    if cert.device_id.trim().is_empty() || cert.device_id != sanitize_terminal_line(&cert.device_id)
    {
        return Err("cert device_id is empty or contains control characters".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// E1 (three machines): a first message (no secure connection yet) was
    /// NOT SENT within about a second while the friend's port answered; the
    /// same text typed again went out. A probe the friend's computer
    /// answered and then closed (it refused us for now: its contact book
    /// still loading after a start or an unlock, or the link closed early) is
    /// tried again before a first message is given up; one that found nobody
    /// listening, no route or a wrong identity is not (s93's dead address
    /// stays NOT SENT within seconds).
    #[test]
    fn a_first_message_probes_again_only_when_the_friend_answered() {
        let refused = format!(
            "LAN 192.168.0.11:17420: ipc LAN_DIAL: {}",
            "LINK_NOT_ACCEPTED: \
            the peer closed the connection after our signed hello, before identifying itself"
        );
        let closed = "ipc LAN_DIAL: LAN_DIAL_PEER_CLOSED: the peer closed the connection \
            without replying"
            .to_string();
        let early = "ipc LAN_DIAL: lan handshake: early eof".to_string();
        let dead = "ipc LAN_DIAL: lan connect 192.168.0.11:17420: Connection refused (os error \
            61)"
        .to_string();
        let silent = "ipc LAN_DIAL: lan connect: timed out".to_string();
        let wrong = "ipc LAN_DIAL: RLB1 identity does not match".to_string();
        for answered in [&refused, &closed, &early] {
            assert!(
                probe_again(true, &[dead.clone(), answered.clone()]),
                "{answered}"
            );
            assert!(
                !probe_again(false, std::slice::from_ref(answered)),
                "queueable: {answered}"
            );
        }
        for nobody in [&dead, &silent, &wrong] {
            assert!(!probe_again(true, std::slice::from_ref(nobody)), "{nobody}");
        }
        assert!(!probe_again(true, &[]));
        const { assert!(FIRST_MESSAGE_PROBES >= 2) };
    }

    /// The daemon's dial answer carries the p2p path; an older daemon's
    /// answer (no `path`) is still a delivery, of unknown path; LAN and
    /// Internet direct are always direct; an answer for another carrier is
    /// refused.
    #[test]
    fn dial_reply_reads_the_path_and_tolerates_an_old_daemon() {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"ack");
        let p2p = |path: Option<&str>| {
            Ok(IpcResponse::P2pDialResult {
                v: IPC_VERSION,
                frames_b64: vec![b64.clone()],
                path: path.map(str::to_string),
            })
        };
        let reply = |path| DialReply {
            frames: vec![b"ack".to_vec()],
            path,
        };
        assert_eq!(
            dial_reply(DialCarrier::P2p, p2p(Some("reversed"))).unwrap(),
            reply(Some(DeliveryPath::Reversed))
        );
        assert_eq!(
            dial_reply(DialCarrier::P2p, p2p(Some("hole_punched"))).unwrap(),
            reply(Some(DeliveryPath::HolePunched))
        );
        // An older daemon, or a token this ash does not know: unknown.
        assert_eq!(
            dial_reply(DialCarrier::P2p, p2p(None)).unwrap(),
            reply(None)
        );
        assert_eq!(
            dial_reply(DialCarrier::P2p, p2p(Some("warp"))).unwrap(),
            reply(None)
        );
        let lan = Ok(IpcResponse::LanDialResult {
            v: IPC_VERSION,
            frames_b64: vec![b64.clone()],
        });
        assert_eq!(
            dial_reply(DialCarrier::Lan, lan.clone()).unwrap(),
            reply(Some(DeliveryPath::Direct))
        );
        let inet = Ok(IpcResponse::InternetDialResult {
            v: IPC_VERSION,
            frames_b64: vec![b64.clone()],
        });
        assert_eq!(
            dial_reply(DialCarrier::Internet, inet).unwrap(),
            reply(Some(DeliveryPath::Direct))
        );
        assert!(dial_reply(DialCarrier::P2p, lan).is_err());
        assert!(dial_reply(DialCarrier::Lan, p2p(Some("direct"))).is_err());
        let err = dial_reply(
            DialCarrier::P2p,
            Ok(IpcResponse::Error {
                v: IPC_VERSION,
                code: "P2P_DIAL".into(),
                message: "P2P_UNREACHABLE".into(),
            }),
        )
        .unwrap_err();
        assert_eq!(err, "ipc P2P_DIAL: P2P_UNREACHABLE");
        // Phase 5 (P5.28): a nearby link is one radio hop (direct); an
        // older raven-node does not know NearbyDial: too old for nearby.
        let near = Ok(IpcResponse::NearbyDialResult {
            v: IPC_VERSION,
            frames_b64: vec![b64.clone()],
        });
        assert_eq!(
            dial_reply(DialCarrier::Nearby, near.clone()).unwrap(),
            reply(Some(DeliveryPath::Direct))
        );
        assert!(dial_reply(DialCarrier::Lan, near).is_err());
        let old = |carrier| {
            dial_reply(
                carrier,
                Ok(IpcResponse::Error {
                    v: IPC_VERSION,
                    code: "IPC_FRAME".into(),
                    message: "unknown variant `nearby_dial`".into(),
                }),
            )
            .unwrap_err()
        };
        assert_eq!(old(DialCarrier::Nearby), NEARBY_TOO_OLD);
        assert_eq!(
            NEARBY_TOO_OLD,
            "raven-node is too old for nearby: update it"
        );
        assert!(old(DialCarrier::P2p).starts_with("ipc IPC_FRAME"));
    }

    /// Phase 5 (P5.28): the nearby dial carrier is the outbox's nearby
    /// carrier, held with its gate, plausible only as the contact's
    /// `nearby:<64 hex>` route, and never shown as an address.
    #[test]
    fn the_nearby_dial_carrier_is_held_named_and_never_an_address() {
        let key = [0x5c; 32];
        let route = DialRoute {
            carrier: DialCarrier::Nearby,
            dial: raven_core::outbox::nearby_dial_for(&key),
        };
        assert_eq!(DialCarrier::Nearby.outbox(), OutboxCarrier::Nearby);
        assert_eq!(dial_carrier_of(OutboxCarrier::Nearby), DialCarrier::Nearby);
        assert_eq!(dial_carrier_of(OutboxCarrier::Onion), DialCarrier::Onion);
        assert_eq!(DialCarrier::Nearby.label(), "nearby_dial");
        assert_eq!(carrier_word(DialCarrier::Nearby), "nearby");
        assert!(DialCarrier::Nearby.plausible(&route.dial));
        for bad in ["127.0.0.1:7420", "nearby:", "nearby:zz", "/p2p/12D3KooW"] {
            assert!(!DialCarrier::Nearby.plausible(bad), "{bad}");
        }
        assert_eq!(
            DialCarrier::Nearby.hold().is_some(),
            !raven_core::nearby_live_enabled()
        );
        assert_eq!(dial_shown(&route), "Bluetooth nearby");
        assert_eq!(ctx_dial(&route), "");
        let lan = DialRoute {
            carrier: DialCarrier::Lan,
            dial: " 192.168.1.20:7420 ".into(),
        };
        assert_eq!(ctx_dial(&lan), "192.168.1.20:7420");
        assert_eq!(
            dial_shown(&lan),
            " 192.168.1.20:7420 ",
            "as it was shown before"
        );
        let handoff = OutboxHandoff::new(
            Path::new("/nonexistent"),
            std::slice::from_ref(&route),
            key,
            None,
        );
        assert_eq!(handoff.choice, CarrierChoice::Nearby);
    }

    /// G2: the probe tries the remembered route first, and what it saw is
    /// learned by the routes as planned (the index of a dialled route maps
    /// back to its planned form; a resolved LAN literal is never stored).
    /// A probe that answers (`Ok(i)`) or fails after `ms`, per route, and
    /// counts the probes that started.
    fn timed_prober(
        plan: &'static [(u64, bool)],
        started: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
    ) -> Prober<usize> {
        std::sync::Arc::new(move |i: usize| {
            started.lock().unwrap().push(i);
            let (ms, ok) = plan[i];
            std::thread::sleep(Duration::from_millis(ms));
            if ok {
                Ok(i)
            } else {
                Err(format!("route {i} did not answer"))
            }
        })
    }

    fn round(
        plan: &'static [(u64, bool)],
        onion: Option<usize>,
        head_ms: u64,
    ) -> (Vec<(usize, bool)>, Vec<usize>, Duration) {
        let started = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let t = std::time::Instant::now();
        let order: Vec<usize> = (0..plan.len()).collect();
        let done = probe_round(
            &order,
            onion,
            Duration::from_millis(head_ms),
            Duration::from_millis(200),
            timed_prober(plan, started.clone()),
        );
        let took = t.elapsed();
        let done = done
            .done
            .into_iter()
            .map(|(i, r, _)| (i, r.is_ok()))
            .collect();
        let started = started.lock().unwrap().clone();
        (done, started, took)
    }

    /// A direct route that fails at once lets the next go at once; one
    /// that answers keeps the rest from starting; Tor alone goes at once.
    #[test]
    fn probes_without_a_tor_route_go_one_after_the_other() {
        let (done, started, _) = round(&[(10, false), (10, true), (10, true)], None, 1_500);
        assert_eq!(done, [(0, false), (1, true)]);
        assert_eq!(started, [0, 1]);
        let (done, _, _) = round(&[(10, true)], Some(0), 1_500);
        assert_eq!(done, [(0, true)]);
    }

    /// The routes still running when another answered are reported apart
    /// (verbose mode names them), and every probe says when it started (E2
    /// r38).
    #[test]
    fn a_round_reports_the_probes_still_running() {
        let started = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let outcome = probe_round(
            &[0, 1],
            None,
            Duration::from_millis(1_500),
            Duration::from_millis(100),
            timed_prober(&[(2_000, false), (20, true)], started),
        );
        assert_eq!(outcome.running, [0]);
        assert!(matches!(outcome.done[..], [(1, Ok(1), _)]));
        assert!(outcome.started_at(0) < Duration::from_millis(50));
        let second = outcome.started_at(1);
        assert!(
            (Duration::from_millis(90)..Duration::from_millis(600)).contains(&second),
            "the stagger: {second:?}"
        );
        let route = DialRoute {
            carrier: DialCarrier::P2p,
            dial: "/p2p/12D3KooWExample".into(),
        };
        assert_eq!(
            race_line(
                &route,
                Duration::from_millis(300),
                "did not answer before another way did",
                Duration::from_millis(400)
            ),
            "p2p_dial /p2p/12D3KooWExample started +0.3 s, did not answer before another way \
             did (0.4 s)"
        );
    }

    /// E2 r9 #1: the direct routes race too. A stale LAN address that
    /// hangs no longer holds the next route back: it starts after the
    /// stagger and its answer carries the send.
    #[test]
    fn a_hanging_lan_route_does_not_hold_the_next_direct_route_back() {
        // Bounds well clear of a busy CI runner's late wakeups (up to about
        // a second seen on macOS) and of what the old order would take.
        let (done, started, took) = round(&[(3_000, false), (50, true)], None, 1_500);
        assert_eq!(done, [(1, true)]);
        assert_eq!(started, [0, 1]);
        assert!(took < Duration::from_millis(2_000), "{took:?}");
        // Nobody answers: every failure is reported, and the round lasts as
        // long as the slowest probe (2.2 s with the stagger), not their sum
        // (4 s).
        let (mut done, _, took) = round(&[(2_000, false), (2_000, false)], None, 1_500);
        done.sort_unstable();
        assert_eq!(done, [(0, false), (1, false)]);
        assert!(took < Duration::from_millis(3_400), "{took:?}");
    }

    /// E2 r9 #1: Tor's head start only for a friend seen on the LAN lately
    /// (or a remembered p2p/Internet route first); an older raven-node that
    /// cannot say keeps it.
    #[test]
    fn tor_gets_no_head_start_for_a_friend_not_seen_on_the_lan_lately() {
        let head = raven_core::onion::ONION_HEAD_START;
        let zero = Duration::ZERO;
        assert_eq!(tor_head_start(true, Some(Some(30)), false), head);
        assert_eq!(tor_head_start(true, Some(Some(3_600)), false), zero);
        // S5 (Tor messaging audit, 2026-11): a learned LAN address in the
        // plan (one the friend told, or the last one it reached us from) is
        // no LAN link seen here lately: frozen §9 gives Tor no head start
        // for it, so the plan's learned addresses are not asked about.
        assert_eq!(tor_head_start(true, Some(None), false), zero);
        // An older raven-node.
        assert_eq!(tor_head_start(true, None, false), head);
        assert_eq!(tor_head_start(false, Some(Some(30)), false), zero);
        assert_eq!(tor_head_start(false, Some(None), true), head);
    }

    /// A send takes its earlier messages along in the order they were
    /// written. The store lists the prepared row first; it is the newest
    /// here, behind two that were written and have no answer yet (a burst
    /// whose Tor link dropped): taken as listed, it reached the friend
    /// before them.
    #[test]
    fn a_sends_earlier_rows_go_in_the_order_they_were_written() {
        use raven_core::{EndpointOutboundKind, EndpointOutboxState};
        let row = |session: u8, index: u32, state| raven_core::EndpointOutbound {
            kind: EndpointOutboundKind::Message,
            session_id: [session; 32],
            object_digest: [index as u8; 32],
            message_id: [index as u8; 16],
            recipient_device: [9; 32],
            ratchet_index: index,
            state,
            immutable_envelope_bytes: Vec::new(),
        };
        let mut rows = vec![
            (row(7, 12, EndpointOutboxState::Prepared), false),
            (row(7, 10, EndpointOutboxState::Queued), true),
            (row(7, 11, EndpointOutboxState::Queued), true),
        ];
        in_write_order(&mut rows);
        let order: Vec<(u32, bool)> = rows
            .iter()
            .map(|(r, again)| (r.ratchet_index, *again))
            .collect();
        assert_eq!(order, [(10, true), (11, true), (12, false)]);
        // Each session's rows stay together, in their own order.
        let mut two = vec![
            (row(3, 5, EndpointOutboxState::Prepared), false),
            (row(7, 2, EndpointOutboxState::Queued), true),
            (row(3, 4, EndpointOutboxState::Queued), true),
            (row(7, 1, EndpointOutboxState::Queued), true),
        ];
        in_write_order(&mut two);
        let order: Vec<(u8, u32)> = two
            .iter()
            .map(|(r, _)| (r.session_id[0], r.ratchet_index))
            .collect();
        assert_eq!(order, [(3, 4), (3, 5), (7, 1), (7, 2)]);
    }

    /// E2 r40 (A): a send that can queue waits for Tor's check
    /// ONION_SEND_BUDGET, not Tor's full dial; a first message's probe and
    /// every message dial keep Tor's full wait; other carriers as asked.
    #[test]
    fn a_queueable_send_waits_for_tor_its_own_budget() {
        let tor = DialCarrier::Onion;
        assert_eq!(
            ipc_dial_wait(tor, QUEUEABLE_PROBE_TIMEOUT, true),
            ONION_SEND_BUDGET
        );
        assert_eq!(
            ipc_dial_wait(tor, DIAL_IPC_TIMEOUT, true),
            ONION_IPC_TIMEOUT
        );
        assert_eq!(
            ipc_dial_wait(tor, QUEUEABLE_PROBE_TIMEOUT, false),
            ONION_IPC_TIMEOUT
        );
        assert_eq!(
            ipc_dial_wait(DialCarrier::Lan, QUEUEABLE_PROBE_TIMEOUT, true),
            QUEUEABLE_PROBE_TIMEOUT
        );
    }

    /// E2 r40 #2: the message dial after Tor answered the check: one more
    /// try at once after a quick failure, none after a slow one or a
    /// refusal, and a failure says Tor answered.
    #[test]
    fn a_tor_message_dial_after_the_check_gets_one_more_try() {
        let run = |plan: Vec<Result<u8, &str>>, within: Duration| {
            let mut plan = plan.into_iter();
            let mut tries = 0;
            let mut notes = Vec::new();
            let got = dial_after_tor_check(
                within,
                || {
                    tries += 1;
                    plan.next().expect("a planned try").map_err(str::to_string)
                },
                &mut |l| notes.push(l),
            );
            // D1 (b): a note for the second try or why there is none,
            // never the error's text.
            assert!(notes.len() <= 1 && notes.iter().all(|n| !n.contains("rendezvous")));
            (got, tries)
        };
        let lost = "ONION_UNREACHABLE (rendezvous failed)";
        let soon = Duration::from_secs(30);
        assert_eq!(run(vec![Ok(1)], soon), (Ok(1), 1));
        assert_eq!(run(vec![Err(lost), Ok(2)], soon), (Ok(2), 2));
        let (got, tries) = run(vec![Err(lost), Err(lost)], soon);
        assert_eq!(tries, 2);
        let e = got.unwrap_err();
        assert!(e.starts_with(ONION_CHECKED_THEN_LOST), "{e}");
        assert!(e.ends_with(lost), "{e}");
        // A slow failure: no second try (the queue tries Tor at once).
        let (got, tries) = run(vec![Err(lost)], Duration::ZERO);
        assert_eq!(tries, 1);
        assert!(got.unwrap_err().starts_with(ONION_CHECKED_THEN_LOST));
        // T1 (c): the link closed after the write (a dropped circuit far
        // more often than the friend refusing): the second try as well, and
        // the words say Tor answered; the code stays in the text.
        let closed = format!("ipc: ONION{PEER_REFUSED_CODE}: closed");
        let (got, tries) = run(vec![Err(closed.as_str()), Ok(3)], soon);
        assert_eq!((got, tries), (Ok(3), 2));
        let (got, tries) = run(vec![Err(closed.as_str()), Err(closed.as_str())], soon);
        assert_eq!(tries, 2);
        let e = got.unwrap_err();
        assert!(e.starts_with(ONION_CHECKED_THEN_LOST), "{e}");
        assert!(is_peer_refusal(&e), "{e}");
    }

    /// A second Tor try that fails before its frames go out hid a first
    /// one whose frames went out, or may have: the send told the friend's
    /// silence, and its message was called one that never left. The first
    /// is told then (and when the second failed on an earlier link only), a
    /// close after its write as a lost link (the second try did not get
    /// through either: never a refusal that ends a row); any other pair
    /// tells the second, as before.
    #[test]
    fn a_tor_second_try_that_fails_before_its_frames_tells_the_first() {
        use raven_core::outbox::FRAMES_MAY_HAVE_GONE;
        let run = |first: &str, second: &str| {
            let mut plan =
                vec![Err::<u8, _>(first.to_string()), Err(second.to_string())].into_iter();
            dial_after_tor_check(
                Duration::from_secs(30),
                || plan.next().expect("a planned try"),
                &mut |_| {},
            )
            .unwrap_err()
        };
        let lost = "ONION_UNREACHABLE (the onion service did not answer)";
        let broke = format!("ipc ONION_DIAL: onion write timeout{FRAMES_MAY_HAVE_GONE}");
        let closed = format!(
            "ipc ONION_DIAL: ONION{PEER_REFUSED_CODE}: the peer closed the connection without \
             replying; the frames were sent, delivery is unconfirmed and a retry is safe"
        );
        let told = |e: &str| {
            e.strip_prefix(&format!("{ONION_CHECKED_THEN_LOST}: "))
                .map(str::to_string)
        };

        assert_eq!(told(&run(&broke, lost)), Some(broke.clone()));
        let e = run(&closed, lost);
        assert_eq!(
            told(&e),
            Some(closed.replace(PEER_REFUSED_CODE, "_DIAL_LINK_LOST"))
        );
        assert!(!is_peer_refusal(&e), "{e}");
        assert!(own_frames_may_have_gone(&e), "{e}");
        // A first try whose frames went out on an earlier link only: the
        // send's own did not, and the word stays the earlier link's.
        let earlier = format!("{broke} {EARLIER_LINK_FAILED}");
        let e = run(&earlier, lost);
        assert_eq!(told(&e), Some(earlier.clone()));
        assert!(!own_frames_may_have_gone(&e), "{e}");
        // A second try that failed on an earlier link after a first whose
        // own frames went out, or may have: the second's own did not go
        // out, so the first tells; the other way round, the second.
        assert_eq!(told(&run(&broke, &earlier)), Some(broke.clone()));
        let e = run(&closed, &earlier);
        assert_eq!(
            told(&e),
            Some(closed.replace(PEER_REFUSED_CODE, "_DIAL_LINK_LOST"))
        );
        assert!(own_frames_may_have_gone(&e), "{e}");
        assert_eq!(told(&run(&earlier, &broke)), Some(broke.clone()));
        assert_eq!(told(&run(&earlier, &earlier)), Some(earlier.clone()));
        // A first try whose earlier links went out before a later one
        // failed before its frames: told over a second that sent nothing.
        let links_went = format!("{lost} {EARLIER_LINKS_WENT}");
        assert_eq!(told(&run(&links_went, lost)), Some(links_went.clone()));
        assert_eq!(told(&run(lost, &links_went)), Some(links_went.clone()));
        assert_eq!(told(&run(&links_went, &broke)), Some(broke.clone()));
        // The second tells: it failed before its frames as well, or its
        // frames went out, or may have, too.
        assert_eq!(told(&run(lost, lost)), Some(lost.to_string()));
        assert_eq!(told(&run(lost, &broke)), Some(broke.clone()));
        assert_eq!(told(&run(&broke, &closed)), Some(closed.clone()));
        assert_eq!(told(&run(&closed, &broke)), Some(broke.clone()));
    }

    /// Whether a send's dial failed once its own frames began to go out: not
    /// when an earlier link of the dial failed (its own did not go out), nor
    /// when it failed before any frame.
    #[test]
    fn a_dial_whose_own_frames_may_have_gone_is_told_apart() {
        use raven_core::outbox::FRAMES_MAY_HAVE_GONE;
        let broke = format!("ipc LAN_DIAL: lan write timeout{FRAMES_MAY_HAVE_GONE}");
        assert!(own_frames_may_have_gone(&broke));
        assert!(own_frames_may_have_gone(
            "ipc LAN_DIAL: LAN_DIAL_PEER_CLOSED: the peer closed the connection without \
             replying; the frames were sent, delivery is unconfirmed and a retry is safe"
        ));
        assert!(!own_frames_may_have_gone(&format!(
            "{broke} {EARLIER_LINK_FAILED}"
        )));
        assert!(!own_frames_may_have_gone(
            "ipc LAN_DIAL: lan connect: cannot connect to <address> (connection refused)"
        ));
        assert!(!own_frames_may_have_gone(
            "ipc LAN_DIAL: lan dial to <address> timed out after 45s while handshake"
        ));
        // A link after the first that failed before its frames: the links
        // before it went out, so the rows they carried may have left this
        // computer, but the dial's own object did not go out.
        let refused = "ipc LAN_DIAL: lan connect: cannot connect to <address> (connection refused)";
        let after_links = format!("{refused} {EARLIER_LINKS_WENT}");
        assert!(!own_frames_may_have_gone(&after_links));
        assert!(
            !raven_core::outbox::frames_may_have_gone(&after_links),
            "never raven-node's word"
        );
        assert!(some_frames_went(&after_links));
        assert!(!some_frames_went(refused));
        assert!(some_frames_went(&broke));
        let earlier = format!("{refused} {EARLIER_LINKS_WENT} {EARLIER_LINK_FAILED}");
        assert!(some_frames_went(&earlier));
        assert_eq!(frames_reach(&broke), 2);
        assert_eq!(frames_reach(&format!("{broke} {EARLIER_LINK_FAILED}")), 1);
        assert_eq!(frames_reach(&after_links), 1);
        assert_eq!(frames_reach(&earlier), 1);
        assert_eq!(frames_reach(refused), 0);
    }

    /// Field test E3 round 2: a send's Tor check ended after 5.2 s with
    /// Tor's "unreachable" and the message was queued, with 20 s of the
    /// send's Tor wait left; the outbox reached the friend over Tor seconds
    /// later. A quick miss is checked once more with what is left of the
    /// wait; a slow one, a refusal, Tor not ready here or a short wait left
    /// is final.
    #[test]
    fn a_quick_tor_miss_is_checked_once_more_within_the_send_wait() {
        let run = |plan: Vec<Result<u8, &str>>, wait: Duration, within: Duration| {
            let mut plan = plan.into_iter();
            let mut waits = Vec::new();
            let got = onion_check_again(
                wait,
                within,
                |w| {
                    waits.push(w);
                    plan.next()
                        .expect("a planned check")
                        .map_err(str::to_string)
                },
                &mut |_| {},
            );
            (got, waits)
        };
        let miss = "ONION_UNREACHABLE: the contact's onion service did not answer over Tor \
                    (rendezvous failed)";
        let wait = ONION_SEND_BUDGET;
        let soon = ONION_CHECK_AGAIN_WITHIN;
        assert_eq!(run(vec![Ok(1)], wait, soon), (Ok(1), vec![wait]));
        let (got, waits) = run(vec![Err(miss), Ok(2)], wait, soon);
        assert_eq!(got, Ok(2));
        assert_eq!(waits.len(), 2);
        assert!(waits[1] <= wait && waits[1] + Duration::from_secs(1) > wait);
        let (got, waits) = run(vec![Err(miss), Err(miss)], wait, soon);
        assert_eq!((got, waits.len()), (Err(miss.to_string()), 2));
        // A slow miss: final.
        let (_, waits) = run(vec![Err(miss)], wait, Duration::ZERO);
        assert_eq!(waits.len(), 1);
        // Too little of the wait left for another rendezvous: final.
        let (_, waits) = run(vec![Err(miss)], ONION_CHECK_AGAIN_MIN_LEFT, soon);
        assert_eq!(waits.len(), 1);
        // Not a miss: a refusal, Tor not ready here, the wait cut short, the
        // outbox already on Tor.
        let refused = format!("ipc: {PEER_REFUSED_CODE}: closed");
        for other in [
            refused.as_str(),
            "ONION_NOT_READY: Tor is not ready on this computer yet",
            "onion_dial Tor: no answer within 25s (the probe was cut short; nothing was sent)",
            TOR_BUSY,
        ] {
            let (got, waits) = run(vec![Err(other)], wait, soon);
            assert_eq!((got, waits.len()), (Err(other.to_string()), 1), "{other}");
        }
    }

    /// E2 r9 #2: a queueable send skips its probes only when every one of
    /// its routes failed lately (the dial as sent); a new route, or one
    /// without a failure, probes them all.
    #[test]
    fn recent_failures_cover_every_route_or_nothing() {
        let lan = DialRoute {
            carrier: DialCarrier::Lan,
            dial: "192.168.0.16:17420".into(),
        };
        let p2p = DialRoute {
            carrier: DialCarrier::P2p,
            dial: "/p2p/12D3KooWExample".into(),
        };
        let tor = DialRoute {
            carrier: DialCarrier::Onion,
            dial: format!("onion:{}", "ab".repeat(32)),
        };
        let fail = |carrier: &str, dial: &str, age_s, error: &str| {
            super::super::ipc_client::RouteFailure {
                carrier: carrier.into(),
                dial: dial.into(),
                age_s,
                error: error.into(),
            }
        };
        // E2 r38 K4: the LAN refused (its Raven stopped), p2p and Tor did not
        // answer: the next send queues at once.
        let all = [
            fail("lan_dial", &lan.dial, 20, "connection refused"),
            fail("p2p_dial", &p2p.dial, 15, "no answer"),
            fail("onion_dial", &tor.dial, 4, "no answer"),
        ];
        let routes = [lan.clone(), p2p.clone(), tor.clone()];
        let plan = ProbePlan::in_order(3);
        let here = |_: std::net::IpAddr| true;
        let recent = recent_failures_with(&routes, &all, false, Some(30), &plan, here);
        let (errors, age) = every_route_failed(&routes, &recent, &plan).unwrap();
        assert_eq!(
            errors,
            [
                "lan_dial 192.168.0.16:17420: connection refused",
                "p2p_dial /p2p/12D3KooWExample: no answer",
                "onion_dial Tor: no answer"
            ]
        );
        assert_eq!(age, 20);
        assert!(skipped_routes(&recent, &plan).len() == 3);
        // E2 r40: the friend on another network. One Tor dial failed, the LAN
        // address (an old one) did not answer, p2p did not: Tor stays in the
        // race (the one route that can work), the others are left out.
        let away = [
            fail("lan_dial", &lan.dial, 20, "no answer within 5.0s"),
            fail("p2p_dial", &p2p.dial, 15, "no answer"),
            fail("onion_dial", &tor.dial, 4, "no answer"),
        ];
        let recent = recent_failures_with(&routes, &away, false, Some(30), &plan, here);
        assert!(every_route_failed(&routes, &recent, &plan).is_none());
        assert_eq!(
            skipped_routes(&recent, &plan)
                .iter()
                .map(|(i, _)| *i)
                .collect::<Vec<_>>(),
            [0, 1]
        );
        // E2 r40 (A): Tor busy with the friend (it did not reach it lately
        // or still dials, and the outbox carries a message to it, Tor
        // first): left out of this send's race, with its failure or, while
        // its dial still runs, as busy; quick queue when the rest failed.
        let busy = recent_failures_with(&routes, &away, true, Some(30), &plan, here);
        assert_eq!(busy[2], Some((TOR_BUSY.to_string(), 4)));
        assert!(every_route_failed(&routes, &busy, &plan).is_some());
        let running = recent_failures_with(&routes, &away[..2], true, Some(30), &plan, here);
        assert_eq!(running[2], Some((TOR_BUSY.to_string(), 0)));
        let skipped = skipped_routes(&running, &plan);
        assert!(
            skipped[2].1.ends_with("Tor (not tried again now)"),
            "{skipped:?}"
        );
        // What the send says when it queues without a dial (field test E3:
        // "failed 0 s ago" while nothing had failed): Tor left to the
        // outbox's earlier message, or every way failed that long ago.
        assert_eq!(
            not_dialled_line("Bob", &running, 0),
            "Raven is already trying to reach Bob over Tor with an earlier message; this one \
             waits with it"
        );
        // Field test E3 round 2: the outbox was delivering the earlier
        // message over Tor; the send said "every way failed 5 s ago".
        assert_eq!(
            not_dialled_line("Bob", &busy, 20),
            "Raven is already trying to reach Bob over Tor with an earlier message; this one \
             waits with it"
        );
        let idle_all = recent_failures_with(&routes, &all, false, Some(30), &plan, here);
        assert_eq!(
            not_dialled_line("Bob", &idle_all, 20),
            "every way to Bob failed 20 s ago; not tried again now"
        );
        // Not busy: Tor is probed whatever failed.
        let idle = recent_failures_with(&routes, &away[..2], false, Some(30), &plan, here);
        assert_eq!(idle[2], None);
        // A refusal at an address not on this network (another computer
        // took the old address) is no sign the friend's Raven stopped.
        let elsewhere = recent_failures_with(&routes, &all, false, Some(30), &plan, |_| false);
        assert!(elsewhere[2].is_none(), "Tor stays in the race");
        // A refusal at an address on this network, but the friend not seen
        // on this LAN lately (an old address another computer took): Tor
        // stays in the race, no quick queue.
        for unseen in [None, Some(LAN_SEEN_SPAN_S + 1)] {
            let old_address = recent_failures_with(&routes, &all, false, unseen, &plan, here);
            assert!(old_address[2].is_none(), "Tor stays in the race");
            assert!(every_route_failed(&routes, &old_address, &plan).is_none());
        }
        // Only two failed lately: no quick queue; those two are left out of
        // the race, the third is probed.
        let recent = recent_failures_with(&routes, &all[..2], false, Some(30), &plan, here);
        assert!(every_route_failed(&routes, &recent, &plan).is_none());
        let left_out = skipped_routes(&recent, &plan);
        assert_eq!(left_out.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [0, 1]);
        assert!(left_out[0]
            .1
            .ends_with("(failed 20 s ago; not tried again now)"));
        let partial = plan.with_known(left_out);
        assert!(partial.known_error(0).is_some() && partial.known_error(2).is_none());
        // A route with another address (it moved): probe it.
        let moved = DialRoute {
            dial: "192.168.0.99:17420".into(),
            ..lan.clone()
        };
        let recent = recent_failures_with(
            &[moved.clone(), p2p.clone(), tor.clone()],
            &all,
            false,
            Some(30),
            &plan,
            here,
        );
        assert!(every_route_failed(&[moved, p2p, tor], &recent, &plan).is_none());
        assert!(recent[0].is_none());
        // Nothing known at all (a first message, an older raven-node): no
        // quick queue.
        assert!(every_route_failed(&routes, &[], &plan).is_none());
        // Nothing failed lately: nothing left out.
        let none = recent_failures(
            std::slice::from_ref(&lan),
            &super::super::ipc_client::ContactReach::default(),
            &ProbePlan::in_order(1),
        );
        assert!(every_route_failed(&[lan], &none, &ProbePlan::in_order(1)).is_none());
        assert!(skipped_routes(&none, &ProbePlan::in_order(1)).is_empty());
    }

    /// A direct route that answers within the head start: Tor is never
    /// probed.
    #[test]
    fn a_quick_direct_answer_keeps_tor_from_starting() {
        let started = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let done = probe_round(
            &[0, 1],
            Some(1),
            Duration::from_millis(400),
            Duration::from_millis(200),
            timed_prober(&[(20, true), (10, true)], started.clone()),
        );
        assert!(done.running.is_empty());
        let done = done.done;
        assert_eq!(done.len(), 1);
        assert!(matches!(done[0], (0, Ok(0), _)));
        // Past the head start: Tor's probe never started.
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(*started.lock().unwrap(), [0]);
    }

    /// A card LAN name for the N3 tests below.
    fn card_name() -> DialRoute {
        DialRoute {
            carrier: DialCarrier::Lan,
            dial: " bob-mac.local:7420 ".into(),
        }
    }

    /// A computer name that never answers (asks no network).
    fn never_answers(_: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        std::thread::sleep(Duration::from_secs(6));
        Err(std::io::Error::other("no answer"))
    }

    /// N3: the race resolves a card's LAN name itself, within its short
    /// bound: one that does not answer fails at the bound (not after 5 s)
    /// as a name not found; one that answers is dialled at its local
    /// address; one off the local network is never dialled. A plan keeps
    /// the routes it resolves in the race when more errors are added.
    #[test]
    fn the_race_resolves_a_card_lan_name_within_its_short_bound() {
        fn answers_local(_: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
            Ok(vec![std::net::SocketAddr::from(([192, 168, 1, 5], port))])
        }
        fn answers_public(_: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
            Ok(vec![std::net::SocketAddr::from(([203, 0, 113, 5], port))])
        }
        let bound = raven_core::outbox::LOCALIZE_RACE_TIMEOUT;
        let began = Instant::now();
        let e = race_localized(&card_name(), never_answers).unwrap_err();
        let took = began.elapsed();
        assert!(
            (bound..bound + Duration::from_millis(500)).contains(&took),
            "{took:?}"
        );
        assert_eq!(
            e,
            "lan connect: cannot resolve bob-mac.local: resolution timed out"
        );
        assert_eq!(
            super::super::ext::classify_cause(&e),
            super::super::ext::Cause::NameNotFound
        );
        assert_eq!(
            race_localized(&card_name(), answers_local),
            Ok(DialRoute {
                carrier: DialCarrier::Lan,
                dial: "192.168.1.5:7420".into(),
            })
        );
        let e = race_localized(&card_name(), answers_public).unwrap_err();
        assert!(
            e.starts_with("not on your local network: a LAN address from a card"),
            "{e}"
        );
        let plan = ProbePlan::in_order(2)
            .resolving_in_race(vec![0])
            .with_known(vec![(1, "down".into())]);
        assert!(plan.resolves_in_race(0) && !plan.resolves_in_race(1));
    }

    /// N3 in the race: a card LAN name that never answers beside Tor. Tor
    /// starts when the name fails, at its bound, and carries the send; the
    /// send waited for nothing before the race (it waited 5 s, then failed).
    #[test]
    fn a_card_lan_name_that_never_answers_does_not_hold_tor() {
        let tor = DialRoute {
            carrier: DialCarrier::Onion,
            dial: format!("onion:{}", "ab".repeat(32)),
        };
        let carried = tor.clone();
        let probe: Prober<DialRoute> = std::sync::Arc::new(move |i: usize| {
            if i == 0 {
                race_localized(&card_name(), never_answers)
            } else {
                std::thread::sleep(Duration::from_millis(50));
                Ok(carried.clone())
            }
        });
        let began = Instant::now();
        let outcome = probe_round(
            &[0, 1],
            Some(1),
            raven_core::onion::ONION_HEAD_START,
            DIRECT_STAGGER,
            probe,
        );
        let took = began.elapsed();
        assert!(
            matches!(&outcome.done[..], [(0, Err(_), _), (1, Ok(r), _)] if *r == tor),
            "{:?}",
            outcome
                .done
                .iter()
                .map(|(i, r, _)| (i, r.is_ok()))
                .collect::<Vec<_>>()
        );
        assert!(took < Duration::from_millis(2_300), "{took:?}");
    }

    /// Field test S15 (mac-b): a stale LAN address takes 8 s to fail. Tor
    /// starts after its head start and answers; the send does not wait for
    /// the LAN probe.
    #[test]
    fn tor_answers_after_its_head_start_while_a_stale_lan_route_hangs() {
        let (done, started, took) = round(&[(3_000, false), (50, true)], Some(1), 200);
        assert_eq!(done, [(1, true)]);
        assert_eq!(started, [0, 1]);
        assert!(took < Duration::from_millis(1_500), "{took:?}");
    }

    /// Every direct route failed before the head start ran out: Tor goes at
    /// once; and a round where nothing answers reports every probe.
    #[test]
    fn tor_goes_at_once_when_the_direct_routes_failed_and_all_failures_are_kept() {
        let (done, _, took) = round(&[(10, false), (10, false), (20, true)], Some(2), 2_000);
        assert_eq!(done, [(0, false), (1, false), (2, true)]);
        assert!(took < Duration::from_millis(1_000), "{took:?}");
        let (mut done, _, _) = round(&[(10, false), (30, false)], Some(1), 50);
        done.sort_unstable();
        assert_eq!(done, [(0, false), (1, false)]);
    }

    #[test]
    fn probe_plan_orders_and_teaches_by_planned_route() {
        let route = |carrier, dial: &str| OutboxRoute {
            carrier,
            dial: dial.into(),
        };
        let saved = route(OutboxCarrier::Lan, "bob-mac.local:7420");
        let learned = route(OutboxCarrier::Lan, "192.168.1.37:7420");
        let inet = route(OutboxCarrier::Internet, "203.0.113.7:7422");
        let planned = vec![saved.clone(), learned.clone(), inet.clone()];
        let plan = ProbePlan::with(planned.clone(), Some(inet.clone()), Some("n1"));
        assert_eq!(plan.first(), 2);
        assert_eq!(plan.order, [2, 0, 1]);
        let plain = ProbePlan::with(planned.clone(), None, Some("n1"));
        assert_eq!((plain.first(), plain.order.clone()), (0, vec![0, 1, 2]));
        assert_eq!(ProbePlan::in_order(2).order, [0, 1]);

        let dir = tempfile::tempdir().unwrap();
        let peer = [7u8; 32];
        let now = now_ms();
        let memory = dir.path().join(route_memory::ROUTE_MEMORY_FILE);
        // Plan order and no tag: nothing is taught.
        ProbePlan::in_order(3).teach(dir.path(), &peer, &[(0, false), (1, true)], now);
        ProbePlan::with(planned.clone(), None, None).teach(
            dir.path(),
            &peer,
            &[(0, false), (1, true)],
            now,
        );
        assert!(!memory.exists());
        // The saved name failed (it was dialled as its resolved literal), the
        // learned address answered: the planned form is remembered.
        plain.teach(dir.path(), &peer, &[(0, false), (1, true), (9, true)], now);
        assert_eq!(
            route_memory::preferred_route(dir.path(), &peer, Some("n1"), now),
            Some(learned.clone())
        );
        // Next time it goes first; it failed then, and the saved name
        // answered: forgotten, nothing new granted.
        let next = ProbePlan::remembered_on(dir.path(), &peer, planned, Some("n1".into()));
        assert_eq!(next.order, [1, 0, 2]);
        next.teach(dir.path(), &peer, &[(1, false), (0, true)], now_ms());
        assert_eq!(
            route_memory::preferred_route(dir.path(), &peer, Some("n1"), now_ms()),
            None
        );
    }

    /// Phase 5 (P5.28): a nearby route is derived live and is never route
    /// evidence: a nearby delivery after a dead LAN address grants nothing
    /// (the LAN route is not taught into an Internet-style preference
    /// either), and nothing remembered ever names nearby.
    #[test]
    fn a_nearby_probe_teaches_the_route_memory_nothing() {
        let lan = OutboxRoute {
            carrier: OutboxCarrier::Lan,
            dial: "192.168.1.37:7420".into(),
        };
        let near = OutboxRoute {
            carrier: OutboxCarrier::Nearby,
            dial: raven_core::outbox::nearby_dial_for(&[3; 32]),
        };
        let dir = tempfile::tempdir().unwrap();
        let peer = [3u8; 32];
        let plan = ProbePlan::with(vec![lan, near], None, Some("n1"));
        plan.teach(dir.path(), &peer, &[(0, false), (1, true)], now_ms());
        assert_eq!(
            route_memory::preferred_route(dir.path(), &peer, Some("n1"), now_ms()),
            None
        );
    }

    fn learning_answer(order: &[&str], state: &str) -> super::super::ipc_client::LearningPlan {
        super::super::ipc_client::LearningPlan {
            order: order.iter().map(|s| (*s).to_string()).collect(),
            why: format!("learn: state={state} order=internet,lan why=failing"),
            state: state.into(),
            carry: Vec::new(),
        }
    }

    /// Phase 6a (P6.16): the queued text names raven-node's carry pick in
    /// its order, with why the first goes first; without carry rows (cold,
    /// off, an older raven-node) today's `deposit_custodians` labels and no
    /// reason. A row without a valid key is skipped.
    #[test]
    fn custodian_words_follow_the_carry_pick() {
        let (carol, dave) = ([0xCA; 32], [0xDA; 32]);
        let label = |k: &[u8; 32]| match k[0] {
            0xCA => "Carol".to_string(),
            0xDA => "Dave".to_string(),
            _ => "a friend".to_string(),
        };
        let set = [(carol, None), (dave, Some(1))];
        assert_eq!(
            custodian_words(&set, &[], label),
            (vec!["Carol".to_string(), "Dave".to_string()], None)
        );
        let row = |key: &[u8; 32], met: &str, delivered, outcomes| raven_core::ipc::LearningCarry {
            peer_pub_hex: hex::encode(key),
            met: met.into(),
            delivered,
            outcomes,
        };
        let bad = raven_core::ipc::LearningCarry {
            peer_pub_hex: "zz".into(),
            ..row(&carol, "often", 0, 0)
        };
        let carry = [bad, row(&dave, "often", 3, 4), row(&carol, "never", 0, 0)];
        assert_eq!(
            custodian_words(&set, &carry, label),
            (
                vec!["Dave".to_string(), "Carol".to_string()],
                Some("Dave first (you meet often; delivered 3 of 4 before)".to_string())
            )
        );
    }

    /// Phase 6a (P6.12): when raven-node uses a learned carrier order for
    /// the contact (`LearningPlan` says `on`), the probe follows it: a
    /// stable sort of the planned routes by carrier, a carrier it does not
    /// name after the named ones, nearby in its slot. The route memory is
    /// neither read (its route does not go first) nor taught.
    #[test]
    fn probe_plan_uses_the_learned_order() {
        let route = |carrier, dial: &str| OutboxRoute {
            carrier,
            dial: dial.into(),
        };
        let saved = route(OutboxCarrier::Lan, "bob-mac.local:7420");
        let learned = route(OutboxCarrier::Lan, "192.168.1.37:7420");
        let inet = route(OutboxCarrier::Internet, "203.0.113.7:7422");
        let near = route(
            OutboxCarrier::Nearby,
            &raven_core::outbox::nearby_dial_for(&[7; 32]),
        );
        let planned = vec![saved.clone(), learned.clone(), inet.clone(), near];
        let dir = tempfile::tempdir().unwrap();
        let peer = [7u8; 32];
        // The memory holds the learned LAN address.
        ProbePlan::with(planned[..3].to_vec(), None, Some("n1")).teach(
            dir.path(),
            &peer,
            &[(0, false), (1, true)],
            now_ms(),
        );
        assert_eq!(
            route_memory::preferred_route(dir.path(), &peer, Some("n1"), now_ms()),
            Some(learned)
        );
        let memory = dir.path().join(route_memory::ROUTE_MEMORY_FILE);
        let before = std::fs::read(&memory).unwrap();
        let answer = learning_answer(&["internet_dial", "lan_dial", "p2p_dial"], "on");
        let plan = ProbePlan::planned_on(
            dir.path(),
            &peer,
            planned.clone(),
            Some("n1".into()),
            Some(Ok(Some(answer))),
        );
        assert_eq!(plan.order, [2, 0, 1, 3]);
        assert_eq!(plan.first(), 2);
        assert!(plan.learned && plan.preferred.is_none() && plan.net.is_none());
        // Learning supersedes the memory: nothing is taught.
        plan.teach(dir.path(), &peer, &[(2, false), (0, true)], now_ms());
        assert_eq!(std::fs::read(&memory).unwrap(), before, "not taught");
        // An order that names only Internet: the LAN routes follow it in
        // plan order.
        let only = learning_answer(&["internet_dial"], "on");
        let plan = ProbePlan::planned_on(dir.path(), &peer, planned, None, Some(Ok(Some(only))));
        assert_eq!(plan.order, [2, 0, 1, 3]);
        // The static order as learned (cold): plan order.
        let cold = learning_answer(&["lan_dial", "internet_dial"], "on");
        let plan = ProbePlan::planned_on(
            dir.path(),
            &peer,
            vec![saved, inet],
            None,
            Some(Ok(Some(cold))),
        );
        assert_eq!(plan.order, [0, 1]);
    }

    /// Phase 6a (P6.12): an older raven-node (`IPC_FRAME`), the learning
    /// hold, an answer that is not `on`, a service that does not answer
    /// within the budget, no service, or not asked at all: today's order,
    /// the remembered route first, and the memory is taught as before.
    #[cfg(unix)]
    #[test]
    fn probe_plan_falls_back_on_ipc_frame_hold_or_timeout() {
        use super::super::ipc_client::{learning_plan_within, test_support::short_tempdir};
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        let lan = OutboxRoute {
            carrier: OutboxCarrier::Lan,
            dial: "192.168.1.37:7420".into(),
        };
        let inet = OutboxRoute {
            carrier: OutboxCarrier::Internet,
            dial: "203.0.113.7:7422".into(),
        };
        let planned = vec![lan.clone(), inet.clone()];
        let dir = short_tempdir();
        let peer = [9u8; 32];
        ProbePlan::with(planned.clone(), None, Some("n1")).teach(
            dir.path(),
            &peer,
            &[(0, false), (1, true)],
            now_ms(),
        );
        // A service that decodes the request as raven-node does and answers
        // each connection in turn; the last one it reads and never answers.
        let listener = UnixListener::bind(raven_core::default_socket_path(dir.path())).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let answers = [
                Some(IpcResponse::Error {
                    v: IPC_VERSION,
                    code: "IPC_FRAME".into(),
                    message: "unknown op".into(),
                }),
                Some(IpcResponse::Error {
                    v: IPC_VERSION,
                    code: "LEARNING_HOLD".into(),
                    message: raven_core::learning::LEARNING_HOLD.into(),
                }),
                Some(IpcResponse::LearningPlan {
                    v: IPC_VERSION,
                    order: vec!["internet_dial".into(), "lan_dial".into()],
                    why: "learn: state=off order=lan,internet why=off".into(),
                    state: "off".into(),
                    carry: Vec::new(),
                }),
                None,
            ];
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut len = [0u8; 4];
                stream.read_exact(&mut len).unwrap();
                let mut frame = len.to_vec();
                frame.resize(4 + u32::from_be_bytes(len) as usize, 0);
                stream.read_exact(&mut frame[4..]).unwrap();
                assert!(matches!(
                    raven_core::decode_request(&frame),
                    Ok(IpcRequest::LearningPlan { .. })
                ));
                match answer {
                    Some(resp) => stream
                        .write_all(&raven_core::encode_response(&resp).unwrap())
                        .unwrap(),
                    None => {
                        let _ = done_rx.recv();
                    }
                }
            }
        });
        let hex_peer = hex::encode(peer);
        let mut answers = Vec::new();
        for _ in 0..3 {
            answers.push(learning_plan_within(
                dir.path(),
                &hex_peer,
                LEARNING_PLAN_TIMEOUT,
            ));
        }
        let started = std::time::Instant::now();
        let stalled = learning_plan_within(dir.path(), &hex_peer, Duration::from_millis(200));
        let waited = started.elapsed();
        let _ = done_tx.send(());
        server.join().unwrap();
        assert_eq!(answers[0], Ok(None), "IPC_FRAME");
        assert_eq!(answers[1], Ok(None), "LEARNING_HOLD");
        assert!(matches!(&answers[2], Ok(Some(p)) if p.state == "off"));
        assert!(stalled.is_err(), "{stalled:?}");
        assert!(waited < LEARNING_PLAN_TIMEOUT, "{waited:?}");
        answers.push(stalled);
        // No service at all, and not asked (learning gate shut).
        let _ = std::fs::remove_file(raven_core::default_socket_path(dir.path()));
        answers.push(learning_plan_within(
            dir.path(),
            &hex_peer,
            LEARNING_PLAN_TIMEOUT,
        ));
        assert!(answers[4].is_err());
        let mut asked: Vec<Option<_>> = answers.into_iter().map(Some).collect();
        asked.push(None);
        for asked in asked {
            let shown = format!("{asked:?}");
            let plan =
                ProbePlan::planned_on(dir.path(), &peer, planned.clone(), Some("n1".into()), asked);
            assert_eq!(plan.order, [1, 0], "{shown}");
            assert_eq!(plan.preferred.as_ref(), Some(&inet), "{shown}");
            assert!(!plan.learned, "{shown}");
        }
        // Taught as before: the remembered Internet route failed, LAN
        // answered, so it is forgotten.
        ProbePlan::planned_on(dir.path(), &peer, planned, Some("n1".into()), None).teach(
            dir.path(),
            &peer,
            &[(1, false), (0, true)],
            now_ms(),
        );
        assert_eq!(
            route_memory::preferred_route(dir.path(), &peer, Some("n1"), now_ms()),
            None
        );
    }

    #[test]
    fn already_sealed_decode_refuses_raw_payload() {
        use base64::Engine;
        let raw = base64::engine::general_purpose::STANDARD.encode(b"hello");
        let err = decode_already_sealed_envelope_b64(&raw).unwrap_err();
        assert!(
            err.contains("already-sealed") || err.contains("RavenEnvelopeV1"),
            "{err}"
        );
    }

    fn lab_cert(user: &Identity, device_id: &str, not_after_ms: u64) -> DeviceCertificate {
        DeviceCertificate::issue(
            user,
            user.public_key_bytes(),
            [7u8; 32],
            device_id,
            0,
            not_after_ms,
            0,
        )
        .unwrap()
    }

    #[test]
    fn imported_peer_cert_must_verify_and_bind() {
        let peer = Identity::from_seed(&[0x31; 32]);
        let other = Identity::from_seed(&[0x32; 32]);
        let pk = peer.public_key_bytes();
        let now = now_ms();
        let good = lab_cert(&peer, PRIMARY_DEVICE_ID, now + 60_000);
        verify_imported_peer_cert(&good, &pk, now).unwrap();

        // Wrong key binding.
        assert!(verify_imported_peer_cert(&good, &other.public_key_bytes(), now).is_err());
        // Tampered device_id breaks the signature (previously accepted unverified).
        let mut forged = good.clone();
        forged.device_id = "ash-other".into();
        assert_eq!(
            verify_imported_peer_cert(&forged, &pk, now).unwrap_err(),
            "DEVICE_CERT_BAD_SIG"
        );
        // Expired.
        let expired = lab_cert(&peer, PRIMARY_DEVICE_ID, 1);
        assert_eq!(
            verify_imported_peer_cert(&expired, &pk, now).unwrap_err(),
            "DEVICE_CERT_EXPIRED"
        );
        // Control characters in a (validly signed) device_id.
        let ctl = lab_cert(&peer, "ash\nprimary", now + 60_000);
        assert!(verify_imported_peer_cert(&ctl, &pk, now).is_err());
    }

    #[test]
    fn peer_cert_cache_refuses_to_overwrite_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let peer = Identity::from_seed(&[0x33; 32]);
        let path = dir.path().join(PEER_CERT_CACHE);
        std::fs::write(&path, b"{not json").unwrap();
        let cert = lab_cert(&peer, PRIMARY_DEVICE_ID, now_ms() + 60_000);
        let err = cache_peer_cert(dir.path(), &peer.public_key_bytes(), &cert).unwrap_err();
        assert!(err.contains("corrupt"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
    }

    #[test]
    fn peer_cert_cache_merges_existing_entries() {
        let dir = tempfile::tempdir().unwrap();
        let a = Identity::from_seed(&[0x34; 32]);
        let b = Identity::from_seed(&[0x35; 32]);
        let now = now_ms();
        cache_peer_cert(
            dir.path(),
            &a.public_key_bytes(),
            &lab_cert(&a, "d", now + 60_000),
        )
        .unwrap();
        cache_peer_cert(
            dir.path(),
            &b.public_key_bytes(),
            &lab_cert(&b, "d", now + 60_000),
        )
        .unwrap();
        let raw = std::fs::read_to_string(dir.path().join(PEER_CERT_CACHE)).unwrap();
        let map: HashMap<String, DeviceCertificate> = serde_json::from_str(&raw).unwrap();
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn peer_cert_cache_import_respects_shared_cap() {
        let dir = tempfile::tempdir().unwrap();
        let a = Identity::from_seed(&[0x37; 32]);
        let now = now_ms();
        let cert = lab_cert(&a, "d", now + 60_000);
        let full: HashMap<String, DeviceCertificate> = (0..MAX_PEER_CERT_CACHE_KEYS)
            .map(|i| (format!("{i:064x}"), cert.clone()))
            .collect();
        let path = dir.path().join(PEER_CERT_CACHE);
        std::fs::write(&path, serde_json::to_string(&full).unwrap()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let err = cache_peer_cert(dir.path(), &a.public_key_bytes(), &cert).unwrap_err();
        assert!(err.contains("full"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // Replacing an existing key does not grow the cache and is allowed.
        let mut existing = [0u8; 32];
        existing[31] = 1;
        cache_peer_cert(dir.path(), &existing, &cert).unwrap();
    }

    #[test]
    fn import_peer_cert_is_lab_gated() {
        if raven_core::pair_init::lab_test_a_enabled() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let peer = Identity::from_seed(&[0x36; 32]);
        let file = dir.path().join("cert.json");
        let cert = lab_cert(&peer, PRIMARY_DEVICE_ID, now_ms() + 60_000);
        std::fs::write(&file, serde_json::to_string(&cert).unwrap()).unwrap();
        let err = import_peer_device_cert(dir.path(), &hex::encode(peer.public_key_bytes()), &file)
            .unwrap_err();
        assert!(err.contains("RAVEN_LAB_TEST_A"), "{err}");
        assert!(!dir.path().join(PEER_CERT_CACHE).exists());
    }

    #[test]
    fn already_sealed_dial_refuses_unpacked_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let err = lan_dial_already_sealed(dir.path(), "127.0.0.1:9", &"ab".repeat(32), b"hello")
            .unwrap_err();
        assert!(
            err.contains("already-sealed") || err.contains("RavenEnvelopeV1"),
            "{err}"
        );
    }
}

#[cfg(test)]
mod revocation_and_offline_tests {
    use super::*;
    use raven_core::device_revocation::DeviceRevocationV1;
    use raven_core::device_sync::RevocationRecord;
    use raven_core::device_sync::RevocationStore;

    const FAR_FUTURE: u64 = u64::MAX / 2;

    /// The lab file-backed stores. These tests must never reach the OS keychain,
    /// whatever environment `cargo test` runs in; set once and left set (a restore
    /// would race with the other tests, which use the same backends).
    fn lab_backends() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            for key in [
                "RAVEN_SESSION_BACKEND",
                "RAVEN_PREKEY_BACKEND",
                "RAVEN_CHAT_HISTORY_BACKEND",
            ] {
                unsafe { std::env::set_var(key, "locked-file") };
            }
        });
    }

    fn cert(user: &Identity, ed: [u8; 32], x: [u8; 32], device_id: &str) -> DeviceCertificate {
        DeviceCertificate::issue(user, ed, x, device_id, 0, FAR_FUTURE, 0).unwrap()
    }

    fn revoke_legacy(owner: &Identity, dir: &Path, device_id: &str) {
        let mut store = RevocationStore::load_checked(dir).unwrap();
        let rec = RevocationRecord::issue(owner, device_id, 1, 10, "test").unwrap();
        assert!(store.apply(rec).unwrap());
        store.save(dir).unwrap();
    }

    fn revoke_rvdr1(owner: &Identity, dir: &Path, victim: &DeviceCertificate) {
        let wire = DeviceRevocationV1 {
            identity_address: owner.address(),
            device_id: victim.device_id.as_bytes().to_vec(),
            device_ed_pub: victim.device_ed_pub,
            device_x_pub: victim.device_x_pub,
            device_cert_hash: raven_core::device_certificate_hash(victim).unwrap(),
            issuer_device_id: b"desk".to_vec(),
            issuer_seq: 1,
            revocation_id: [9u8; 16],
            reason_code: 1,
            created_at_ms: 10,
            signature: [0u8; 64],
        }
        .sign(owner)
        .unwrap()
        .encode()
        .unwrap();
        let mut store = RevocationStore::load_checked(dir).unwrap();
        assert!(store.apply_rvdr1(&owner.public_key_bytes(), &wire).unwrap());
        store.save(dir).unwrap();
    }

    #[test]
    fn peer_denial_is_lineage_aware_not_just_legacy_device_id() {
        let owner = Identity::from_seed(&[0x61; 32]);
        let dev = Identity::from_seed(&[0x62; 32]);
        let phone = cert(&owner, dev.public_key_bytes(), [3u8; 32], "phone");
        // Same keys re-certified under a new device_id (the RVDR1 §2.2 evasion).
        let recert = cert(&owner, dev.public_key_bytes(), [3u8; 32], "phone-2");
        let fresh = cert(
            &owner,
            Identity::from_seed(&[0x63; 32]).public_key_bytes(),
            [5u8; 32],
            "tablet",
        );

        let clean = tempfile::tempdir().unwrap();
        assert!(!peer_lineage_denied(clean.path(), &phone).unwrap());

        let legacy = tempfile::tempdir().unwrap();
        revoke_legacy(&owner, legacy.path(), "phone");
        assert!(peer_lineage_denied(legacy.path(), &phone).unwrap());
        assert!(!peer_lineage_denied(legacy.path(), &fresh).unwrap());

        let rvdr1 = tempfile::tempdir().unwrap();
        revoke_rvdr1(&owner, rvdr1.path(), &phone);
        assert!(peer_lineage_denied(rvdr1.path(), &phone).unwrap());
        assert!(
            peer_lineage_denied(rvdr1.path(), &recert).unwrap(),
            "reused keys under a new device_id stay denied"
        );
        assert!(!peer_lineage_denied(rvdr1.path(), &fresh).unwrap());
        // The old predicate (what ACK acceptance used) missed exactly this case.
        let store = RevocationStore::load_checked(rvdr1.path()).unwrap();
        assert!(!store.is_revoked(&hex::encode(recert.user_ed_pub), &recert.device_id));
    }

    #[test]
    fn peer_denial_refuses_a_corrupt_revocation_store() {
        let owner = Identity::from_seed(&[0x64; 32]);
        let phone = cert(&owner, [1u8; 32], [2u8; 32], "phone");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("revocations.json"), b"{not json").unwrap();
        assert!(peer_lineage_denied(dir.path(), &phone).is_err());
    }

    /// An existing confirmed session skips the PairInit-time check, so the send
    /// path itself must refuse a revoked peer lineage (daemon parity), judged on
    /// the certificate the session is bound to.
    #[test]
    fn send_path_refuses_revoked_peer_lineage() {
        // Lab backend: this test must never touch the OS keychain.
        lab_backends();
        let local = Identity::from_seed(&[0x65; 32]);
        let peer = Identity::from_seed(&[0x66; 32]);
        let dev = Identity::from_seed(&[0x67; 32]);
        let peer_cert = cert(&peer, dev.public_key_bytes(), [7u8; 32], "phone");
        let recert = cert(&peer, dev.public_key_bytes(), [7u8; 32], "phone-2");
        let digest = |c: &DeviceCertificate| raven_core::device_certificate_hash(c).unwrap();

        let check = |dir: &Path, victim: &DeviceCertificate, bound: &DeviceCertificate| {
            let (local_cert, _registry) = ensure_local_device_cert(dir, &local).unwrap();
            let mut store = IndexedSessionStore::open(dir).unwrap();
            refuse_revoked_peer(dir, &mut store, &local_cert, victim, &digest(bound))
        };

        let clean = tempfile::tempdir().unwrap();
        check(clean.path(), &peer_cert, &peer_cert).expect("unrevoked peer is allowed");

        let legacy = tempfile::tempdir().unwrap();
        revoke_legacy(&peer, legacy.path(), "phone");
        let err = check(legacy.path(), &peer_cert, &peer_cert).unwrap_err();
        assert!(err.contains(raven_core::ATSAM_LINEAGE_REVOKED), "{err}");
        assert!(err.contains("peer device lineage is revoked"), "{err}");

        // A session established under `recert` is lineage-checked on `recert`.
        let rvdr1 = tempfile::tempdir().unwrap();
        revoke_rvdr1(&peer, rvdr1.path(), &peer_cert);
        let err = check(rvdr1.path(), &recert, &recert).unwrap_err();
        assert!(err.contains(raven_core::ATSAM_LINEAGE_REVOKED), "{err}");
    }

    /// The holder of a legacy-revoked device key re-certifies it under a new
    /// `device_id`: the legacy `(user, device_id)` record no longer matches, so
    /// only the session binding stops the send.
    #[test]
    fn send_path_refuses_recertified_cert_that_evades_a_legacy_revocation() {
        lab_backends();
        let local = Identity::from_seed(&[0x6a; 32]);
        let peer = Identity::from_seed(&[0x6b; 32]);
        let dev = Identity::from_seed(&[0x6c; 32]);
        let bound = cert(&peer, dev.public_key_bytes(), [7u8; 32], "phone");
        let recert = cert(&peer, dev.public_key_bytes(), [7u8; 32], "phone-2");
        let bound_digest = raven_core::device_certificate_hash(&bound).unwrap();

        let dir = tempfile::tempdir().unwrap();
        revoke_legacy(&peer, dir.path(), "phone");
        // The lineage check alone is evaded by the new device_id.
        assert!(peer_lineage_denied(dir.path(), &bound).unwrap());
        assert!(!peer_lineage_denied(dir.path(), &recert).unwrap());

        let (local_cert, _registry) = ensure_local_device_cert(dir.path(), &local).unwrap();
        let mut store = IndexedSessionStore::open(dir.path()).unwrap();
        let err = refuse_revoked_peer(dir.path(), &mut store, &local_cert, &recert, &bound_digest)
            .unwrap_err();
        assert!(err.starts_with(raven_core::ATSAM_SESSION_REQUIRED), "{err}");
        assert!(err.contains("not the one bound"), "{err}");
        assert!(err.contains("nothing was sent"), "{err}");
        // The cert the session is bound to is still refused as revoked.
        let err = refuse_revoked_peer(dir.path(), &mut store, &local_cert, &bound, &bound_digest)
            .unwrap_err();
        assert!(err.contains(raven_core::ATSAM_LINEAGE_REVOKED), "{err}");
    }

    #[test]
    fn session_bound_cert_check_is_exact_on_the_cert_hash() {
        let owner = Identity::from_seed(&[0x6d; 32]);
        let dev = Identity::from_seed(&[0x6e; 32]);
        let bound = cert(&owner, dev.public_key_bytes(), [3u8; 32], "phone");
        let digest = raven_core::device_certificate_hash(&bound).unwrap();
        require_session_bound_peer_cert(&bound, &digest).unwrap();
        // Same keys, new device_id: a different certificate.
        let recert = cert(&owner, dev.public_key_bytes(), [3u8; 32], "phone-2");
        assert!(require_session_bound_peer_cert(&recert, &digest).is_err());
        // An all-zero digest binds nothing.
        assert!(require_session_bound_peer_cert(&bound, &[0u8; 32]).is_err());
    }

    /// The recipient the outcome sentences name in these tests.
    fn bob_ctx(dir: &Path) -> SendCtx {
        SendCtx {
            name: "Bob".into(),
            selector: "--petname Bob".into(),
            dial: "127.0.0.1:9".into(),
            data_dir: Some(dir.to_path_buf()),
            ..SendCtx::default()
        }
    }

    #[test]
    fn chat_text_with_the_reserved_app_prefix_is_never_sent() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::from_seed(&[0x6b; 32]);
        let routes = [DialRoute {
            carrier: DialCarrier::Lan,
            dial: "127.0.0.1:9".into(),
        }];
        let peer = hex::encode(Identity::from_seed(&[0x6c; 32]).public_key_bytes());
        for text in ["RVNAPP/1 a2a-request/1 00\n{}", "RVNAPP/"] {
            let err = run_pair_init_and_send_routes(
                dir.path(),
                &id,
                &routes,
                &ProbePlan::in_order(1),
                &peer,
                text,
                &bob_ctx(dir.path()),
            )
            .unwrap_err();
            assert_eq!(err, RESERVED_PREFIX_REFUSAL);
        }
        // Only the prefix is reserved, not the word.
        assert!(raven_core::app_channel::chat_text_allowed(
            "see RVNAPP/1 in the spec"
        ));
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "nothing was created"
        );
    }

    /// The one text under a reserved prefix a send may carry: an
    /// attachment's offer of a photo, a voice note or a file, in its one
    /// byte form, while the app engine holds its guard for this thread's
    /// send. Without the guard, after it, on another thread, and for every
    /// other reserved text even under it: refused as ever.
    #[test]
    fn only_the_engines_own_attachment_offer_passes_the_reserved_prefix() {
        use raven_core::attachment::blob::{Key, Shape};
        use raven_core::attachment::offer::{gone_text, BlobRef, Offer};
        let blob = || BlobRef {
            shape: Shape::of(200_000).unwrap(),
            key: Key::from_bytes([1u8; 32]),
            root: [2u8; 32],
        };
        let photo = Offer::photo(blob(), "", 800, 600, &[1, 2, 3])
            .unwrap()
            .encode()
            .unwrap();
        let file = Offer::file(blob(), "application/pdf", "a.pdf", "")
            .unwrap()
            .encode()
            .unwrap();
        let stored = Offer::photo(blob(), "", 800, 600, &[1, 2, 3])
            .unwrap()
            .stored()
            .encode();
        let one_chunk = BlobRef {
            shape: Shape::one_chunk(20_000).unwrap(),
            key: Key::from_bytes([3u8; 32]),
            root: [4u8; 32],
        };
        let profile = Offer::profile(one_chunk, 1, 0, 384, &[9])
            .unwrap()
            .encode()
            .unwrap();
        let gone = gone_text(&[5u8; 16]);
        let mut broken = photo.clone();
        broken.replace_range(100..101, "!");
        let never = [
            profile.as_str(),
            stored.as_str(),
            gone.as_str(),
            broken.as_str(),
            "RVNATT/",
            "RVNATT/1 offer\n{}",
            "RVNGRP/1 msg\n{}",
            "RVNAPP/1 x",
        ];
        // No guard: nothing under a reserved prefix passes.
        for text in [photo.as_str(), file.as_str()].into_iter().chain(never) {
            assert!(!send_text_allowed(text), "{}", &text[..text.len().min(20)]);
        }
        assert!(send_text_allowed("hello"));
        {
            let _guard = EngineOfferGuard::set();
            assert!(send_text_allowed(&photo));
            assert!(send_text_allowed(&file));
            assert!(send_text_allowed("hello"));
            for text in never {
                assert!(!send_text_allowed(text), "{}", &text[..text.len().min(20)]);
            }
            // Per thread: a send on another thread is not let through.
            let other = photo.clone();
            let elsewhere = std::thread::spawn(move || send_text_allowed(&other));
            assert!(!elsewhere.join().unwrap());
        }
        // The guard went with its send.
        assert!(!send_text_allowed(&photo));
        {
            // The picture pass's guard lets a profile offer through, and
            // nothing else under a reserved prefix: not a photo's offer.
            let _guard = PictureOfferGuard::set();
            assert!(send_text_allowed(&profile));
            assert!(send_text_allowed("hello"));
            let others = [photo.as_str(), file.as_str()]
                .into_iter()
                .chain(never)
                .filter(|text| *text != profile.as_str());
            for text in others {
                assert!(!send_text_allowed(text), "{}", &text[..text.len().min(20)]);
            }
            let other = profile.clone();
            let elsewhere = std::thread::spawn(move || send_text_allowed(&other));
            assert!(!elsewhere.join().unwrap());
        }
        assert!(!send_text_allowed(&profile));
        assert!(!send_text_allowed(&file));
    }

    #[test]
    fn only_the_sends_own_message_is_marked_for_friend_custody() {
        let dir = tempfile::tempdir().unwrap();
        let peer_pub = Identity::from_seed(&[0x6a; 32]).public_key_bytes();
        let routes = [DialRoute {
            carrier: DialCarrier::Lan,
            dial: "127.0.0.1:9".into(),
        }];
        let later = now_ms() + 3_600_000;
        let (own, earlier, forced, closed) = ([1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16]);
        use raven_core::custody_gate::{set_custody_gates_for_this_thread, CustodyGates};
        // Gate closed: nothing is marked, whatever the send asked for.
        set_custody_gates_for_this_thread(Some(CustodyGates {
            live: false,
            wan: false,
        }));
        OutboxHandoff::new(dir.path(), &routes, peer_pub, None)
            .with_custody(true)
            .record_own(&closed, later);
        set_custody_gates_for_this_thread(Some(CustodyGates {
            live: true,
            wan: false,
        }));
        let auto = OutboxHandoff::new(dir.path(), &routes, peer_pub, None).with_custody(true);
        auto.record(&earlier, later);
        let _ = auto.note_own(&own, later);
        // `--carrier lan`: the send forced a carrier, so no friend carries it.
        let lan = OutboxHandoff::new(dir.path(), &routes, peer_pub, None).with_custody(false);
        lan.record_own(&forced, later);
        set_custody_gates_for_this_thread(None);
        let records = raven_core::outbox::object_route_records(dir.path(), now_ms()).unwrap();
        assert!(!records[&closed].custody, "custody gate closed");
        assert!(records[&own].custody, "own message, no carrier forced");
        assert!(
            !records[&earlier].custody,
            "an earlier row keeps its own send's choice"
        );
        assert!(
            !records[&forced].custody,
            "a forced carrier never goes via a friend"
        );
    }

    /// G4: a send that forced no carrier records `auto` even when this attempt
    /// had a single LAN route; `lan` only when asked. A later handoff that
    /// re-notes the row never changes the choice it was recorded with.
    #[test]
    fn a_send_that_forced_no_carrier_records_auto_on_one_lan_route() {
        let dir = tempfile::tempdir().unwrap();
        let peer_pub = Identity::from_seed(&[0x6b; 32]).public_key_bytes();
        let routes = [DialRoute {
            carrier: DialCarrier::Lan,
            dial: "127.0.0.1:9".into(),
        }];
        let later = now_ms() + 3_600_000;
        let (own, forced, derived) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let handoff = |choice| OutboxHandoff::new(dir.path(), &routes, peer_pub, choice);
        handoff(Some(CarrierChoice::Auto)).record_own(&own, later);
        handoff(Some(CarrierChoice::Lan)).record_own(&forced, later);
        handoff(None).record_own(&derived, later);
        let lan = OutboxRoute {
            carrier: OutboxCarrier::Lan,
            dial: "127.0.0.1:9".into(),
        };
        let records = raven_core::outbox::object_route_records(dir.path(), now_ms()).unwrap();
        assert_eq!(records[&own].choice, CarrierChoice::Auto);
        assert_eq!(records[&own].routes, vec![lan.clone()]);
        assert_eq!(records[&forced].choice, CarrierChoice::Lan);
        assert_eq!(
            records[&derived].choice,
            CarrierChoice::Lan,
            "no choice given: derived from the one LAN route"
        );
        // Re-noted by a later send of the other kind: unchanged.
        handoff(Some(CarrierChoice::Lan)).record(&own, later);
        handoff(Some(CarrierChoice::Auto)).record(&forced, later);
        let records = raven_core::outbox::object_route_records(dir.path(), now_ms()).unwrap();
        assert_eq!(records[&own].choice, CarrierChoice::Auto);
        assert_eq!(records[&forced].choice, CarrierChoice::Lan);
        assert_eq!(records[&forced].routes, vec![lan]);
    }

    #[test]
    fn unreachable_peer_without_a_session_says_nothing_was_queued() {
        lab_backends();
        let dir = tempfile::tempdir().unwrap();
        let local = Identity::from_seed(&[0x68; 32]);
        let peer = Identity::from_seed(&[0x69; 32]);
        let peer_pub = peer.public_key_bytes();
        assert!(offline_send_target(dir.path(), &peer_pub)
            .unwrap()
            .is_none());

        let (local_cert, registry) = ensure_local_device_cert(dir.path(), &local).unwrap();
        let routes = [DialRoute {
            carrier: DialCarrier::Lan,
            dial: "127.0.0.1:9".into(),
        }];
        let handoff = OutboxHandoff::new(dir.path(), &routes, peer_pub, None);
        let lock = SendLockHold::new(
            dir.path(),
            peer_pub,
            acquire_send_lock(dir.path(), &peer_pub).unwrap(),
        );
        let err = send_when_peer_unreachable(
            dir.path(),
            &local,
            &registry,
            &local_cert,
            "127.0.0.1:9",
            &hex::encode(peer_pub),
            &peer_pub,
            "hello",
            DialCarrier::Lan,
            "ipc LAN_DIAL: lan connect: cannot connect to 127.0.0.1:9 (127.0.0.1:9: Connection \
             refused (os error 61))"
                .into(),
            &bob_ctx(dir.path()),
            &handoff,
            &lock,
        )
        .unwrap_err();
        assert!(err.starts_with("NOT SENT: "), "{err}");
        assert!(err.contains("Bob"), "names the person: {err}");
        assert!(
            !dir.path()
                .join(raven_core::outbox::OUTBOX_ROUTES_FILE)
                .exists(),
            "nothing was queued, so nothing was handed to the outbox"
        );
        assert!(err.contains("It was not kept"), "{err}");
        assert!(
            err.contains("a first message needs you and Bob both online"),
            "{err}"
        );
        assert!(
            err.contains("Ask Bob to open Raven, then send again."),
            "gives the next step: {err}"
        );
        assert!(
            err.contains("(technical: ipc LAN_DIAL: lan connect")
                && err.contains("Connection refused"),
            "the raw text stays at the end: {err}"
        );
        assert!(!err.contains("status delivered"), "{err}");
    }

    #[test]
    fn delivery_status_wording_distinguishes_queued_from_not_sent() {
        let ctx = bob_ctx(Path::new("/p"));
        let day = RetryNote {
            expires_at_ms: now_ms() + raven_core::ENVELOPE_VALIDITY_MS,
            copy_expires_at_ms: 0,
            background: false,
            custodians: Vec::new(),
            carry_first: None,
        };
        let queued = queued_text(
            &ctx,
            "ipc LAN_DIAL: lan dial timeout; mid=abababab…",
            "\"see you at 5\"",
            &day,
        );
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        assert!(queued.contains("queued locally"), "{queued}");
        assert!(queued.contains("\"see you at 5\""), "{queued}");
        assert!(queued.contains("abababab"), "{queued}");
        assert!(queued.contains("timeout"), "{queued}");
        // The retry promise carries the real window (the envelope validity, a
        // day), and says when nothing retries in the background.
        assert!(queued.contains("in about 24 h)"), "{queued}");
        assert!(queued.contains("expires"), "{queued}");
        assert!(queued.contains("NOT retried automatically"), "{queued}");
        let kept = queued_text(
            &ctx,
            "ipc LAN_DIAL: lan dial timeout; mid=abababab…",
            "\"see you at 5\"",
            &RetryNote {
                background: true,
                ..day.clone()
            },
        );
        assert!(kept.contains("raven-node keeps trying"), "{kept}");
        assert!(!kept.contains("NOT retried"), "{kept}");
        assert!(SUPERSEDED_SESSION.contains("marked failed"));
        assert!(EXPIRED_BEFORE_DELIVERY.contains("marked expired (not delivered)"));
        for why in [EXPIRED_BEFORE_DELIVERY, SUPERSEDED_SESSION] {
            assert!(why.contains("send it again"), "{why}");
        }
        let held = earlier_undelivered_text(
            &ctx,
            "ipc LAN_DIAL: lan dial timeout",
            "\"see you at 5\"",
            &day,
        );
        assert!(held.starts_with("NOT SENT"), "{held}");
        assert!(held.contains("not queued"), "{held}");
        assert!(!held.contains("queued locally"), "{held}");
        let unconfirmed = unconfirmed_text(
            &ctx,
            "WAITING_FOR_ENDPOINT_ACK: no sealed ACK came back; mid=abababab…",
            "",
            &day,
        );
        assert!(
            unconfirmed.starts_with("sent, delivery unconfirmed"),
            "{unconfirmed}"
        );
        assert!(unconfirmed.contains("Do not retype it"), "{unconfirmed}");
    }

    #[test]
    fn internet_hold_message_is_the_shared_gate_text() {
        assert!(INTERNET_DIRECT_HOLD.starts_with("INTERNET_DIRECT_HOLD:"));
        assert!(INTERNET_DIRECT_HOLD.contains("RAVEN_LAB_TEST_A=0"));
        assert!(INTERNET_DIRECT_HOLD.contains("INTERNET_DIRECT_PRODUCTION_ENABLED=true"));
        assert!(!INTERNET_DIRECT_HOLD.contains("lab-only"));
    }
}

/// The whole `ash send` path against an in-process stand-in for the local daemon
/// and the peer (a UDS server that answers `LanDial` by driving the peer's real
/// `dispatch_frame`), with the lab file backends so nothing touches an OS
/// keystore. Black-box for the send logic: only the daemon boundary is faked.
#[cfg(all(test, unix))]
mod send_path_tests {
    use super::super::ipc_client::test_support::short_tempdir;
    use super::*;
    use base64::Engine;
    use raven_core::envelope::EnvType;
    use raven_core::ipc::{decode_request, encode_response};
    use raven_core::lan_dispatch::{dispatch_frame, encode_local_offer, local_bundle};
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    use std::sync::Arc;

    const DOWN: u8 = 0;
    const UP: u8 = 1;
    const REFUSE_ALL: u8 = 2;

    const PEER_CLOSED_TEXT: &str = "LAN_DIAL_PEER_CLOSED: the peer closed the connection without \
        replying; the frames were sent, delivery is unconfirmed and a retry is safe";

    fn lab_backends() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            for key in [
                "RAVEN_SESSION_BACKEND",
                "RAVEN_PREKEY_BACKEND",
                "RAVEN_CHAT_HISTORY_BACKEND",
            ] {
                unsafe { std::env::set_var(key, "locked-file") };
            }
        });
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn contacts_json(peer: &[u8; 32]) -> String {
        format!(
            r#"[{{"petname":"Peer","public_tag":"","alias":"","address":"","pub_hex":"{}","pinned":false,"lan_dial":""}}]"#,
            hex::encode(peer)
        )
    }

    /// Faults the fake daemon injects; each counts down as it fires.
    #[derive(Default)]
    struct Faults {
        /// Message frames the peer refuses (closes on) before it behaves again.
        refuse_messages: AtomicUsize,
        /// Dials that carry frames and that the peer's listener sheds at the
        /// handshake (none of the frames reaches it), before it accepts again.
        shed_frame_dials: AtomicUsize,
        /// Message frames the peer takes whose ACK never comes back (a late
        /// ACK, or one the link lost).
        drop_acks: AtomicUsize,
        /// Dials with frames whose link closes once the peer took them all,
        /// before any reply comes back (a Tor circuit that dropped).
        close_after_write: AtomicUsize,
        /// Dials with frames whose link breaks once the peer took them all,
        /// before any reply comes back, as raven-node words a write or a
        /// read that ran out of time then: the frames may have been
        /// delivered.
        break_after_write: AtomicUsize,
        /// Once a fault after the write fired (`close_after_write`,
        /// `break_after_write`), the peer is down: a second try fails
        /// before its frames go out.
        down_after_write_fault: std::sync::atomic::AtomicBool,
        /// Dials with frames the peer answers in full, after each of which
        /// it is down: the next link of the same send cannot connect.
        down_after_answer: AtomicUsize,
        /// Frame-less dials (a send's check) that fail with raven-node's
        /// word that frames may have gone (its route hints and update
        /// exchange go first), before it answers again.
        break_probes: AtomicUsize,
        /// What the peer saw: the frame count of each dial that carried a
        /// message, in order.
        message_dials: std::sync::Mutex<Vec<usize>>,
        /// For each dial that carried a message: was the sender's per-peer
        /// send lock free while it ran?
        lock_free: std::sync::Mutex<Vec<bool>>,
        /// For each dial that carried a message: how many route records the
        /// sender held while it ran.
        recorded: std::sync::Mutex<Vec<usize>>,
        /// Frame-less dials (a send's check) the peer saw.
        probes: AtomicUsize,
        /// PairInits the peer takes whose PairResponse never comes back.
        drop_pair_responses: AtomicUsize,
        /// raven-node's `ContactReach` says the LAN route failed 3 s ago
        /// (else it is an older raven-node that does not know it).
        reach_failed: std::sync::atomic::AtomicBool,
    }

    impl Faults {
        fn message_dials(&self) -> Vec<usize> {
            self.message_dials.lock().unwrap().clone()
        }
    }

    /// Fire one unit of a fault counter: decrement it if positive.
    /// (A plain CAS loop: `fetch_update` is deprecated from Rust 1.99, and its
    /// `try_update` replacement does not exist on the pinned CI toolchain.)
    fn fire(counter: &AtomicUsize) -> bool {
        let mut left = counter.load(Ordering::SeqCst);
        while left > 0 {
            match counter.compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(actual) => left = actual,
            }
        }
        false
    }

    struct Rig {
        a: tempfile::TempDir,
        b: tempfile::TempDir,
        alice: Identity,
        bob: Identity,
        mode: Arc<AtomicU8>,
        faults: Arc<Faults>,
        /// How Alice reaches Bob: the LAN (`127.0.0.1:9`) or Tor (Bob's
        /// onion route).
        carrier: DialCarrier,
        route: String,
    }

    impl Rig {
        fn new(seed: u8) -> Self {
            Self::on(seed, DialCarrier::Lan)
        }

        /// Alice reaches Bob over Tor only (a verified contact).
        fn onion(seed: u8) -> Self {
            Self::on(seed, DialCarrier::Onion)
        }

        fn on(seed: u8, carrier: DialCarrier) -> Self {
            lab_backends();
            let a = short_tempdir();
            let b = short_tempdir();
            let alice = Identity::from_seed(&[seed; 32]);
            let bob = Identity::from_seed(&[seed.wrapping_add(1); 32]);
            ensure_lab_local_material(a.path(), &alice).unwrap();
            ensure_lab_local_material(b.path(), &bob).unwrap();
            let a_bundle = local_bundle(a.path(), &alice).unwrap();
            let bob_pub = bob.public_key_bytes();
            let alice_pub = alice.public_key_bytes();
            let book = |peer: &[u8; 32]| {
                let json = contacts_json(peer);
                if carrier == DialCarrier::Lan {
                    json
                } else {
                    json.replace(r#""pinned":false"#, r#""pinned":true"#)
                }
            };
            std::fs::write(a.path().join("contacts.json"), book(&bob_pub)).unwrap();
            std::fs::write(b.path().join("contacts.json"), book(&alice_pub)).unwrap();
            let mode = Arc::new(AtomicU8::new(UP));
            let faults = Arc::new(Faults::default());
            let route = match carrier {
                DialCarrier::Onion => raven_core::onion::dial_for(
                    &Identity::from_seed(&[seed.wrapping_add(2); 32]).public_key_bytes(),
                ),
                _ => "127.0.0.1:9".to_string(),
            };

            let listener = UnixListener::bind(raven_core::default_socket_path(a.path())).unwrap();
            let (b_dir, bob2, m, f) = (
                b.path().to_path_buf(),
                Identity::from_seed(&[seed.wrapping_add(1); 32]),
                mode.clone(),
                faults.clone(),
            );
            let a_dir = a.path().to_path_buf();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let peer = Peer {
                        b_dir: &b_dir,
                        bob: &bob2,
                        a_bundle: &a_bundle,
                        alice_pub: &alice_pub,
                        a_dir: &a_dir,
                        bob_pub: &bob_pub,
                    };
                    serve_one(&mut stream, &peer, &m, &f);
                }
            });
            Self {
                a,
                b,
                alice,
                bob,
                mode,
                faults,
                carrier,
                route,
            }
        }

        fn send(&self, text: &str) -> Result<(), String> {
            self.send_recording(text, None)
        }

        /// `send` with what the send asked for (`SendCtx::choice`).
        fn send_choosing(&self, text: &str, choice: CarrierChoice) -> Result<(), String> {
            self.send_recording(text, Some(choice))
        }

        fn send_recording(&self, text: &str, choice: Option<CarrierChoice>) -> Result<(), String> {
            let route = DialRoute {
                carrier: self.carrier,
                dial: self.route.clone(),
            };
            run_pair_init_and_send_on(
                self.a.path(),
                &self.alice,
                &self.route,
                &hex::encode(self.bob.public_key_bytes()),
                text,
                self.carrier,
                &SendCtx {
                    name: "Peer".into(),
                    selector: "--petname Peer".into(),
                    dial: ctx_dial(&route),
                    data_dir: Some(self.a.path().to_path_buf()),
                    choice,
                    ..SendCtx::default()
                },
            )
        }

        fn set_mode(&self, mode: u8) {
            self.mode.store(mode, Ordering::SeqCst);
        }

        fn bob_inbox(&self) -> Vec<String> {
            let mut store = IndexedSessionStore::open(self.b.path()).unwrap();
            let mut texts: Vec<String> = store
                .list_endpoint_inbox()
                .unwrap()
                .into_iter()
                .map(|row| String::from_utf8_lossy(&row.plaintext).into_owned())
                .collect();
            texts.sort();
            texts
        }

        fn alice_sessions(&self) -> usize {
            IndexedSessionStore::open(self.a.path())
                .unwrap()
                .find_confirmed_sessions_for_peer_at(&self.bob.public_key_bytes(), now_ms())
                .unwrap()
                .len()
        }

        /// Messages to Bob still waiting: prepared, or queued without an ACK
        /// (an unreachable peer's messages are handed to the outbox queue).
        fn alice_pending(&self) -> usize {
            self.alice_waiting().len()
        }

        fn alice_waiting(&self) -> Vec<raven_core::EndpointOutbound> {
            let store = IndexedSessionStore::open(self.a.path()).unwrap();
            let bob = self.bob.public_key_bytes();
            let mut rows = store
                .pending_endpoint_outbound_for_recipient(Some(&bob))
                .unwrap();
            rows.extend(
                store
                    .awaiting_ack_endpoint_outbound_for_recipient(Some(&bob))
                    .unwrap(),
            );
            rows.retain(|row| row.kind == EndpointOutboundKind::Message);
            rows
        }

        fn alice_history(&self) -> Vec<(String, String)> {
            raven_core::ChatHistory::load(self.a.path())
                .unwrap()
                .entries
                .into_iter()
                .filter(|e| e.direction == "out")
                .map(|e| (e.body, e.delivery))
                .collect()
        }
    }

    /// Bob's side of the fake daemon, and what it checks on Alice's.
    struct Peer<'a> {
        b_dir: &'a Path,
        bob: &'a Identity,
        a_bundle: &'a raven_core::LanBundle,
        alice_pub: &'a [u8; 32],
        /// Alice's profile and Bob's key: the send lock it looks at.
        a_dir: &'a Path,
        bob_pub: &'a [u8; 32],
    }

    /// One framed `IpcRequest` in, one framed `IpcResponse` out: a LAN dial
    /// or a Tor dial, Bob's dispatcher behind it.
    fn serve_one(stream: &mut UnixStream, peer: &Peer<'_>, mode: &AtomicU8, faults: &Faults) {
        let mut len = [0u8; 4];
        if stream.read_exact(&mut len).is_err() {
            return;
        }
        let mut frame = len.to_vec();
        frame.resize(4 + u32::from_be_bytes(len) as usize, 0);
        if stream.read_exact(&mut frame[4..]).is_err() {
            return;
        }
        let (label, frames_b64) = match decode_request(&frame) {
            Ok(IpcRequest::Ping { .. }) => {
                let _ = stream
                    .write_all(&encode_response(&IpcResponse::Pong { v: IPC_VERSION }).unwrap());
                return;
            }
            Ok(IpcRequest::ContactReach { .. }) if faults.reach_failed.load(Ordering::SeqCst) => {
                let answer = IpcResponse::ContactReach {
                    v: IPC_VERSION,
                    lan_seen_s: None,
                    failed: vec![raven_core::ipc::RouteFailure {
                        carrier: "lan_dial".into(),
                        route: 0,
                        age_s: 3,
                        error: "lan connect: cannot connect to <address> (timed out)".into(),
                    }],
                    tor_busy: false,
                };
                let _ = stream.write_all(&encode_response(&answer).unwrap());
                return;
            }
            Ok(IpcRequest::LanDial { frames_b64, .. }) => ("LAN", frames_b64),
            Ok(IpcRequest::OnionDial { frames_b64, .. }) => ("ONION", frames_b64),
            _ => ("LAN", Vec::new()),
        };
        let onion = label == "ONION";
        let is_dial = matches!(
            decode_request(&frame),
            Ok(IpcRequest::LanDial { .. } | IpcRequest::OnionDial { .. })
        );
        let error = |message: &str| IpcResponse::Error {
            v: IPC_VERSION,
            code: format!("{label}_DIAL"),
            message: message.into(),
        };
        let peer_closed = PEER_CLOSED_TEXT.replacen("LAN", label, 1);
        let response = if !is_dial {
            error("unsupported request")
        } else {
            let frames: Vec<Vec<u8>> = frames_b64
                .iter()
                .map(|s| base64::engine::general_purpose::STANDARD.decode(s).unwrap())
                .collect();
            // A Message envelope (a PairInit rides one too), and a chat
            // message.
            let is_message = |f: &[u8]| {
                Envelope::unpack(f).is_some_and(|e| e.env_type == EnvType::Message as u8)
            };
            let is_chat = |f: &[u8]| {
                is_message(f)
                    && matches!(
                        classify_packed_envelope(f),
                        PairInitOobClassify::NotPairInitOob
                    )
            };
            let messages = frames.iter().filter(|f| is_chat(f)).count();
            if frames.is_empty() {
                faults.probes.fetch_add(1, Ordering::SeqCst);
            }
            let is_pair_init = |f: &[u8]| {
                matches!(
                    classify_packed_envelope(f),
                    PairInitOobClassify::PairInit(_)
                )
            };
            if messages > 0 {
                faults.message_dials.lock().unwrap().push(frames.len());
                let free =
                    PeerSendLock::acquire_within(peer.a_dir, peer.bob_pub, Duration::ZERO).is_ok();
                faults.lock_free.lock().unwrap().push(free);
                let records = raven_core::outbox::object_route_records(peer.a_dir, now_ms())
                    .map_or(0, |r| r.len());
                faults.recorded.lock().unwrap().push(records);
            }
            let switch = mode;
            let mode = mode.load(Ordering::SeqCst);
            let shed = !frames.is_empty() && fire(&faults.shed_frame_dials);
            if mode == DOWN {
                error(if onion {
                    "ONION_UNREACHABLE (the onion service did not answer)"
                } else {
                    "lan connect: cannot connect to 127.0.0.1:9 (connection refused)"
                })
            } else if frames.is_empty() && fire(&faults.break_probes) {
                error(&format!(
                    "{} write timeout{}",
                    label.to_ascii_lowercase(),
                    raven_core::outbox::FRAMES_MAY_HAVE_GONE
                ))
            } else if shed {
                // The listener hung up in the middle of the handshake: nothing
                // of ours was processed.
                error(
                    "peer closed the connection during the handshake (3 attempts); the \
                     peer may be at its connection limit or may not be a RAVEN node",
                )
            } else {
                let offer = encode_local_offer(peer.b_dir, peer.bob).unwrap();
                let mut replies = vec![b64(&offer)];
                let mut failure = None;
                for f in &frames {
                    let refused =
                        mode == REFUSE_ALL || (is_message(f) && fire(&faults.refuse_messages));
                    if refused {
                        failure = Some(peer_closed.clone());
                        break;
                    }
                    match dispatch_frame(peer.b_dir, peer.bob, peer.a_bundle, peer.alice_pub, f) {
                        Ok(more) if is_chat(f) && fire(&faults.drop_acks) => drop(more),
                        Ok(more) if is_pair_init(f) && fire(&faults.drop_pair_responses) => {
                            drop(more)
                        }
                        Ok(more) => replies.extend(more.iter().map(|r| b64(r))),
                        Err(_) => {
                            // The daemon closes on a dispatch error: the dialer
                            // sees a silent peer.
                            failure = Some(peer_closed.clone());
                            break;
                        }
                    }
                }
                let after_write = failure.is_none() && !frames.is_empty();
                if after_write && fire(&faults.close_after_write) {
                    failure = Some(peer_closed.clone());
                } else if after_write && fire(&faults.break_after_write) {
                    failure = Some(format!(
                        "{} write timeout{}",
                        label.to_ascii_lowercase(),
                        raven_core::outbox::FRAMES_MAY_HAVE_GONE
                    ));
                }
                if after_write
                    && failure.is_some()
                    && faults.down_after_write_fault.load(Ordering::SeqCst)
                {
                    switch.store(DOWN, Ordering::SeqCst);
                }
                if after_write && failure.is_none() && fire(&faults.down_after_answer) {
                    switch.store(DOWN, Ordering::SeqCst);
                }
                match failure {
                    Some(text) => error(&text),
                    None if onion => IpcResponse::OnionDialResult {
                        v: IPC_VERSION,
                        frames_b64: replies,
                    },
                    None => IpcResponse::LanDialResult {
                        v: IPC_VERSION,
                        frames_b64: replies,
                    },
                }
            }
        };
        let _ = stream.write_all(&encode_response(&response).unwrap());
    }

    fn mid_of(queued_text: &str) -> String {
        let after = queued_text.split("mid=").nth(1).expect("mid= in text");
        after
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect()
    }

    /// The headline regression. A queued message M1 is retried (and delivered) at
    /// the start of the next send; a *new* message that then fails before its own
    /// dial (here: a control character) reported "not delivered yet: message
    /// mid=<M1> is queued locally" because the retry had left its binding and
    /// staged flag behind. The new text was never staged: it must say so.
    #[test]
    fn a_new_message_that_fails_early_is_not_reported_as_queued_under_the_earlier_one() {
        let rig = Rig::new(0x80);
        rig.send("hello").expect("first contact delivers");
        rig.set_mode(DOWN);
        let queued = rig.send("queued one").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        let m1 = mid_of(&queued);
        rig.set_mode(UP);

        let err = rig.send("bad\u{1b}[31mtext").unwrap_err();
        assert!(err.starts_with("NOT SENT: "), "{err}");
        assert!(err.contains("Nothing was queued"), "{err}");
        assert!(!err.contains("queued locally"), "{err}");
        assert!(
            !err.contains(&m1),
            "must not name the earlier message: {err}"
        );
        assert_eq!(
            send_failure_line(&err),
            err,
            "and the CLI prints it as it is: no queued prefix, no second refusal prefix"
        );
        // The retry of M1 inside that send did deliver it, and nothing of the new
        // text was staged anywhere.
        assert_eq!(rig.bob_inbox(), vec!["hello", "queued one"]);
        assert_eq!(rig.alice_pending(), 0);
        assert!(
            rig.alice_history()
                .iter()
                .all(|(body, _)| !body.contains("bad")),
            "{:?}",
            rig.alice_history()
        );
        // The channel is healthy afterwards.
        rig.send("fine").unwrap();
        assert_eq!(rig.bob_inbox(), vec!["fine", "hello", "queued one"]);
    }

    /// A refused retry of a row on the *current* session is kept (the refusal may
    /// be transient), and since T1 (Tor messaging audit, 2026-11) it no longer
    /// fails the new message ("NOT SENT: an earlier message ..."): the new one
    /// waits too, both for raven-node's outbox, and the reason is the refusal.
    #[test]
    fn refused_retry_on_the_current_session_keeps_the_row_and_says_why() {
        let rig = Rig::new(0x82);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let queued = rig.send("held back").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        rig.set_mode(UP);
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);

        let err = rig.send("second").unwrap_err();
        assert!(err.starts_with(super::super::ext::QUEUED_PREFIX), "{err}");
        assert!(err.contains("PEER_CLOSED"), "{err}");
        assert_eq!(
            rig.alice_pending(),
            2,
            "the earlier row waits, and this one"
        );
        // Once the peer behaves, the next send delivers all of them, on one
        // link: the refused one is still prepared, and rides it too rather
        // than a link of its own under the send lock (T13 b).
        let before = rig.faults.message_dials().len();
        rig.send("third").unwrap();
        assert_eq!(rig.faults.message_dials()[before..], [3]);
        assert!(rig.faults.lock_free.lock().unwrap()[before..]
            .iter()
            .all(|free| *free));
        assert_eq!(
            rig.bob_inbox(),
            vec!["held back", "hello", "second", "third"]
        );
        assert_eq!(rig.alice_pending(), 0);
    }

    /// The outcome of a send that must never say NOT SENT: queued (Waiting)
    /// or sent without its ACK yet (Sent), or delivered.
    fn assert_not_failed(outcome: &Result<(), String>) {
        if let Err(e) = outcome {
            assert!(
                e.starts_with(super::super::ext::QUEUED_PREFIX)
                    || e.starts_with(super::super::ext::UNCONFIRMED_PREFIX),
                "{e}"
            );
        }
    }

    /// T1 (Tor messaging audit, 2026-11): the friend answered the check, the
    /// send went out again with an earlier message whose ACK did not come
    /// back, and the NEW message ended "NOT SENT: an earlier message ... has
    /// not confirmed it yet". With a confirmed session an earlier message
    /// never fails the new one: it goes out and is delivered, and the
    /// earlier one waits for its ACK (raven-node's outbox sends it again).
    #[test]
    fn an_earlier_message_whose_ack_stays_away_never_fails_the_new_one() {
        let rig = Rig::new(0xA0);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let queued = rig.send("held back").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        rig.set_mode(UP);
        rig.faults.drop_acks.store(1, Ordering::SeqCst);

        let outcome = rig.send("the new one");
        assert_not_failed(&outcome);
        assert_eq!(outcome, Ok(()), "its own ACK came back");
        assert_eq!(rig.bob_inbox(), vec!["held back", "hello", "the new one"]);
        let waiting = rig.alice_waiting();
        assert_eq!(waiting.len(), 1, "the earlier one still waits for its ACK");
        // The next send delivers it.
        rig.send("later").unwrap();
        assert_eq!(rig.alice_pending(), 0);
    }

    /// T1: the same when the link closes right after the frames were
    /// written (a dropped stream; on the LAN raven-node calls it a close):
    /// the earlier message no longer fails the new one, which waits.
    #[test]
    fn an_earlier_message_whose_link_closed_after_the_write_never_fails_the_new_one() {
        let rig = Rig::new(0xA2);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let queued = rig.send("held back").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        rig.set_mode(UP);
        rig.faults.close_after_write.store(1, Ordering::SeqCst);

        let outcome = rig.send("the new one");
        assert!(outcome.is_err(), "no ACK came back");
        assert_not_failed(&outcome);
        rig.send("later").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec!["held back", "hello", "later", "the new one"]
        );
        assert_eq!(rig.alice_pending(), 0);
    }

    /// T1 (a): every earlier message to the friend was re-dialled on a Tor
    /// link of its own before the new one (one link per message). They now
    /// go out with the new message on one link, in order, as raven-node's
    /// outbox sends them.
    #[test]
    fn the_earlier_messages_go_out_with_the_new_one_on_one_link() {
        let rig = Rig::new(0xA4);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        assert!(rig.send("one").is_err());
        assert!(rig.send("two").is_err());
        assert_eq!(rig.alice_pending(), 2);
        rig.set_mode(UP);
        let before = rig.faults.message_dials().len();

        rig.send("three").unwrap();
        let dials = rig.faults.message_dials()[before..].to_vec();
        assert_eq!(dials, [3], "one link, three frames");
        assert_eq!(rig.bob_inbox(), vec!["hello", "one", "three", "two"]);
        assert_eq!(rig.alice_pending(), 0);
        assert!(rig
            .alice_history()
            .iter()
            .all(|(_, state)| state == "delivered"));
    }

    /// T1 (a): one link carries at most 16 frames, as raven-node's outbox
    /// puts on one: the earlier messages past them go on the link before,
    /// in order, never a link each again; and with every one of the 32 that
    /// may wait going out with it, the new one is not refused as one too
    /// many.
    #[test]
    fn at_most_sixteen_frames_ride_one_link_the_rest_go_on_the_link_before() {
        let rig = Rig::new(0xAC);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        for i in 0..MAX_QUEUED_PER_PEER {
            assert!(rig.send(&format!("queued {i:02}")).is_err());
        }
        rig.set_mode(UP);
        let before = rig.faults.message_dials().len();
        rig.send("the new one").unwrap();
        assert_eq!(rig.faults.message_dials()[before..], [16, 16, 1]);
        assert_eq!(rig.alice_pending(), 0);
        assert_eq!(rig.bob_inbox().len(), MAX_QUEUED_PER_PEER + 2);
    }

    /// The links of a send's dial: at most 16 frames and
    /// [`SEND_DIAL_BYTES`] each, in order, the new message on the last.
    #[test]
    fn a_dials_frames_split_into_links_in_order() {
        let small = vec![vec![0u8; 100]; 33];
        assert_eq!(dial_chunks(&small), [0..16, 16..32, 32..33]);
        let big = raven_core::lan_noise::MAX_TRANSPORT_PLAINTEXT;
        let large = vec![vec![0u8; big]; 5];
        let chunks = dial_chunks(&large);
        assert!(
            chunks.iter().all(|r| r.len() * big <= SEND_DIAL_BYTES),
            "{chunks:?}"
        );
        assert_eq!(chunks.first().map(|r| r.start), Some(0));
        assert_eq!(chunks.last().map(|r| r.end), Some(5));
        assert!(chunks.windows(2).all(|w| w[0].end == w[1].start));
        assert!(dial_chunks(&[]).is_empty());
    }

    /// T10 (Tor messaging audit, 2026-11): once the 24 h session ended,
    /// every send took the first-message path, as if the message could not
    /// wait: Tor's full check (85 s), and what raven-node saw lately was
    /// ignored. With the long horizon on it can wait (it is parked): a
    /// send whose every way failed moments ago parks it at once instead of
    /// dialling again. (The session here has 5 minutes left, so it takes no
    /// new message (T10 4) and the send has none to queue under, as after
    /// its end, with no timing to wait out.)
    #[test]
    fn with_no_session_to_queue_under_a_send_honours_what_raven_node_saw_lately() {
        let _horizon = HorizonOn::set(true);
        raven_core::lan_dispatch::set_lab_session_lifetime_for_this_thread(Some(5 * 60_000));
        let rig = Rig::new(0xB0);
        rig.send("hello").unwrap();
        raven_core::lan_dispatch::set_lab_session_lifetime_for_this_thread(None);
        rig.set_mode(DOWN);
        rig.faults.reach_failed.store(true, Ordering::SeqCst);
        let probes = rig.faults.probes.load(Ordering::SeqCst);

        let err = rig.send("after the end").unwrap_err();
        assert!(err.starts_with(super::super::ext::QUEUED_PREFIX), "{err}");
        assert!(err.contains("HORIZON_PARKED"), "{err}");
        assert_eq!(
            rig.faults.probes.load(Ordering::SeqCst),
            probes,
            "not dialled again"
        );
    }

    /// T10 (2): the friend answered the check, the PairInit of the new
    /// session went out, and its PairResponse was lost: the message was
    /// parked, and the friend held a session this side never finished. The
    /// same PairInit is sent once more (the friend answers an exact replay
    /// from its cache), and the message goes out.
    #[test]
    fn a_lost_pair_response_is_asked_for_again_with_the_same_pair_init() {
        let rig = Rig::new(0xB2);
        rig.faults.drop_pair_responses.store(1, Ordering::SeqCst);
        rig.send("hello")
            .expect("delivered after the PairInit's replay");
        assert_eq!(rig.alice_sessions(), 1);
        assert_eq!(rig.bob_inbox(), vec!["hello"]);
        assert_eq!(rig.faults.drop_pair_responses.load(Ordering::SeqCst), 0);
    }

    /// T10 (4): no margin at a session's end: a message sealed in its last
    /// minutes was refused once the link and the clocks took longer. A
    /// session with less than 10 minutes left takes no new message: the
    /// send sets up a new one.
    #[test]
    fn a_session_about_to_end_takes_no_new_message() {
        raven_core::lan_dispatch::set_lab_session_lifetime_for_this_thread(Some(5 * 60_000));
        let rig = Rig::new(0xB4);
        rig.send("hello").unwrap();
        raven_core::lan_dispatch::set_lab_session_lifetime_for_this_thread(None);
        assert_eq!(rig.alice_sessions(), 1);
        rig.send("in its last minutes").unwrap();
        assert_eq!(rig.alice_sessions(), 2, "a new session");
        assert_eq!(rig.bob_inbox(), vec!["hello", "in its last minutes"]);
    }

    /// What the send path told its note sink (D1 b), per friend key.
    static NOTES: std::sync::Mutex<Vec<([u8; 32], String)>> = std::sync::Mutex::new(Vec::new());

    fn note_sink(peer: &[u8; 32], line: &str) {
        NOTES.lock().unwrap().push((*peer, line.to_string()));
    }

    fn notes_for(peer: &[u8; 32]) -> Vec<String> {
        NOTES
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == peer)
            .map(|(_, l)| l.clone())
            .collect()
    }

    /// D1 (b), Tor messaging audit 2026-11: an iPhone send left no trace of
    /// its path (the engine's notes went to the app's stdout, which nothing
    /// keeps). They also reach a note sink, which the engine points at
    /// raven-node's log: counts, times and codes only, never the text.
    #[test]
    fn the_send_paths_notes_reach_its_sink_with_counts_and_codes_only() {
        set_send_note_sink(note_sink);
        let rig = Rig::onion(0xC4);
        let bob = rig.bob.public_key_bytes();
        rig.send("hello over tor").unwrap();
        rig.faults.close_after_write.store(1, Ordering::SeqCst);
        rig.send("a private text").unwrap();
        rig.set_mode(DOWN);
        assert!(rig.send("a private one waits").is_err());
        rig.set_mode(UP);
        rig.send("a private one after").unwrap();
        let notes = notes_for(&bob);
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("Tor message dial: second try after ")),
            "{notes:#?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n == "earlier messages: 1 with this message"),
            "{notes:#?}"
        );
        assert!(notes.iter().all(|n| !n.contains("private")), "{notes:#?}");
    }

    /// D1 (b): a send that waited for the friend's send lock says how long.
    #[test]
    fn a_send_that_waited_for_the_lock_notes_how_long() {
        set_send_note_sink(note_sink);
        let rig = Rig::new(0xC6);
        let bob = rig.bob.public_key_bytes();
        rig.send("hello").unwrap();
        let held = PeerSendLock::acquire_within(rig.a.path(), &bob, Duration::ZERO).unwrap();
        // Let go a second after the send's check (it asks for the lock right
        // after it), however slow the machine.
        let faults = Arc::clone(&rig.faults);
        let probes = faults.probes.load(Ordering::SeqCst);
        let releaser = std::thread::spawn(move || {
            while faults.probes.load(Ordering::SeqCst) == probes {
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_secs(1));
            drop(held);
        });
        rig.send("behind the lock").unwrap();
        releaser.join().unwrap();
        let notes = notes_for(&bob);
        assert!(
            notes.iter().any(|n| n.starts_with("send lock: waited ")),
            "{notes:#?}"
        );
    }

    /// One link's frames fit one IPC request (base64 and its framing).
    #[test]
    fn one_links_frames_fit_one_ipc_request() {
        let b64 = SEND_DIAL_BYTES.div_ceil(3) * 4;
        let framing = 64 * SEND_DIAL_FRAMES + 1024;
        assert!(b64 + framing < raven_core::ipc::MAX_IPC_FRAME, "{b64}");
    }

    /// T1 (c): over Tor a link that closes after the write is a lost link
    /// (a dropped circuit far more often than a friend refusing): the
    /// message dial gets its second try at once, and its copy that did
    /// arrive is answered as a duplicate. It read as the friend's refusal:
    /// no second try, and the message waited.
    #[test]
    fn over_tor_a_close_after_the_write_gets_the_second_try() {
        let rig = Rig::onion(0xA6);
        rig.send("hello over tor").unwrap();
        rig.faults.close_after_write.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        rig.send("second over tor")
            .expect("delivered on the second try");
        assert_eq!(rig.faults.message_dials()[before..], [1, 1]);
        assert_eq!(rig.bob_inbox(), vec!["hello over tor", "second over tor"]);
        assert_eq!(rig.alice_pending(), 0);
    }

    /// T1 (c) with an earlier message: over Tor it is the same lost link,
    /// never the earlier message failing the new one.
    #[test]
    fn over_tor_an_earlier_message_closed_after_the_write_never_fails_the_new_one() {
        let rig = Rig::onion(0xA8);
        rig.send("hello over tor").unwrap();
        rig.set_mode(DOWN);
        assert!(rig.send("held back").is_err());
        rig.set_mode(UP);
        rig.faults.close_after_write.store(2, Ordering::SeqCst);

        let outcome = rig.send("the new one");
        assert_not_failed(&outcome);
        rig.send("later").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec!["held back", "hello over tor", "later", "the new one"]
        );
    }

    /// A message whose own dial broke once the friend took its frames (a
    /// write or a read that ran out of time: raven-node says the frames may
    /// have been delivered) was called one that never left this computer:
    /// unsent, and "they did not answer". It may already be on the friend's
    /// computer: not unsent, and the words say so. It goes again, and the
    /// copy that did arrive is not shown twice. A dial that reached nobody
    /// keeps its words, and its message never left.
    #[test]
    fn a_message_whose_own_dial_broke_after_the_write_may_have_arrived() {
        use super::super::ext::{MAY_HAVE_ARRIVED, QUEUED_PREFIX};
        let rig = Rig::new(0xD0);
        rig.send("hello").unwrap();
        rig.faults.break_after_write.store(1, Ordering::SeqCst);

        let err = rig.send("broke on its way").unwrap_err();
        assert!(err.starts_with(QUEUED_PREFIX), "{err}");
        assert!(err.starts_with(MAY_HAVE_ARRIVED), "{err}");
        assert!(!err.contains("did not answer"), "{err}");
        assert!(
            err.contains(raven_core::outbox::FRAMES_MAY_HAVE_GONE),
            "{err}"
        );
        assert_eq!(rig.bob_inbox(), vec!["broke on its way", "hello"]);
        let waiting = rig.alice_waiting();
        assert_eq!(waiting.len(), 1, "queued");
        assert!(
            alice_record(&rig, &waiting[0].message_id).is_some_and(|r| !r.unsent),
            "it may have left this computer"
        );

        rig.send("later").unwrap();
        assert_eq!(rig.bob_inbox(), vec!["broke on its way", "hello", "later"]);
        assert_eq!(rig.alice_pending(), 0);
        assert!(
            rig.alice_history()
                .iter()
                .all(|(_, state)| state == "delivered"),
            "{:?}",
            rig.alice_history()
        );

        let down = Rig::new(0xD3);
        down.send("hello").unwrap();
        down.set_mode(DOWN);
        let err = down.send("never left").unwrap_err();
        assert!(err.starts_with(QUEUED_PREFIX), "{err}");
        assert!(!err.contains(MAY_HAVE_ARRIVED), "{err}");
        let waiting = down.alice_waiting();
        assert_eq!(waiting.len(), 1, "queued");
        assert!(alice_record(&down, &waiting[0].message_id).is_some_and(|r| r.unsent));
    }

    /// Over Tor the same, and a second try that fails before its frames go
    /// out (the friend is gone by then) no longer hides that the first
    /// one's may have arrived: the send told the second's failure, and its
    /// message was called one that never left. A close after the first's
    /// write is told as a lost link then, not as the friend's refusal.
    #[test]
    fn over_tor_a_second_try_that_fails_first_keeps_the_first_tries_word() {
        use super::super::ext::{MAY_HAVE_ARRIVED, QUEUED_PREFIX};
        for (seed, close) in [(0xD6, false), (0xE0, true)] {
            let rig = Rig::onion(seed);
            rig.send("hello over tor").unwrap();
            let fault = if close {
                &rig.faults.close_after_write
            } else {
                &rig.faults.break_after_write
            };
            fault.store(1, Ordering::SeqCst);
            rig.faults
                .down_after_write_fault
                .store(true, Ordering::SeqCst);
            let before = rig.faults.message_dials().len();

            let err = rig.send("on its way").unwrap_err();
            assert_eq!(
                rig.faults.message_dials()[before..],
                [1, 1],
                "{seed:#x}: the second try ran"
            );
            assert!(err.starts_with(QUEUED_PREFIX), "{err}");
            assert!(err.starts_with(MAY_HAVE_ARRIVED), "{err}");
            assert!(err.contains(ONION_CHECKED_THEN_LOST), "{err}");
            assert!(!is_peer_refusal(&err), "{err}");
            assert_eq!(rig.bob_inbox(), vec!["hello over tor", "on its way"]);
            let waiting = rig.alice_waiting();
            assert_eq!(waiting.len(), 1, "{seed:#x}: queued");
            assert!(
                alice_record(&rig, &waiting[0].message_id).is_some_and(|r| !r.unsent),
                "{seed:#x}: it may have left this computer"
            );

            rig.faults
                .down_after_write_fault
                .store(false, Ordering::SeqCst);
            rig.set_mode(UP);
            rig.send("later").unwrap();
            assert_eq!(
                rig.bob_inbox(),
                vec!["hello over tor", "later", "on its way"]
            );
            assert_eq!(rig.alice_pending(), 0);
        }
    }

    /// The earlier messages that went out with it on its broken dial may
    /// have arrived too: one queued while the friend could not be reached
    /// is no longer called unsent.
    #[test]
    fn earlier_messages_on_a_dial_that_broke_after_the_write_are_not_unsent() {
        let rig = Rig::new(0xE3);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        assert!(rig.send("held back").is_err());
        let held = rig.alice_waiting().remove(0).message_id;
        assert!(alice_record(&rig, &held).is_some_and(|r| r.unsent));
        rig.set_mode(UP);
        rig.faults.break_after_write.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        let err = rig.send("the new one").unwrap_err();
        assert_eq!(rig.faults.message_dials()[before..], [2], "one link, both");
        assert!(
            err.starts_with(super::super::ext::MAY_HAVE_ARRIVED),
            "{err}"
        );
        assert_eq!(rig.bob_inbox(), vec!["held back", "hello", "the new one"]);
        let waiting = rig.alice_waiting();
        assert_eq!(waiting.len(), 2, "both wait for their ACKs");
        assert!(
            waiting
                .iter()
                .all(|row| alice_record(&rig, &row.message_id).is_some_and(|r| !r.unsent)),
            "both may have left this computer"
        );

        rig.send("later").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec!["held back", "hello", "later", "the new one"]
        );
        assert_eq!(rig.alice_pending(), 0);
    }

    /// The earlier messages on a link of their own (the new message failed
    /// before its dial): one whose link broke once the friend took it may
    /// have arrived as well, never unsent.
    #[test]
    fn earlier_messages_on_their_own_link_that_broke_after_the_write_are_not_unsent() {
        let rig = Rig::new(0xE6);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        assert!(rig.send("held back").is_err());
        let held = rig.alice_waiting().remove(0).message_id;
        assert!(alice_record(&rig, &held).is_some_and(|r| r.unsent));
        rig.set_mode(UP);
        rig.faults.break_after_write.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        let err = rig.send("bad\u{1b}[31mtext").unwrap_err();
        assert!(err.starts_with("NOT SENT: "), "{err}");
        assert_eq!(
            rig.faults.message_dials()[before..],
            [1],
            "a link of its own"
        );
        assert_eq!(rig.bob_inbox(), vec!["held back", "hello"]);
        assert!(
            alice_record(&rig, &held).is_some_and(|r| !r.unsent),
            "it may have left this computer"
        );

        rig.send("later").unwrap();
        assert_eq!(rig.bob_inbox(), vec!["held back", "hello", "later"]);
        assert_eq!(rig.alice_pending(), 0);
    }

    /// Sixteen messages queued while Bob could not be reached go first,
    /// on the first link of the new message's dial, and stay queued in the
    /// store until their answers come.
    fn sixteen_queued(rig: &Rig) -> Vec<[u8; 16]> {
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        for i in 0..SEND_DIAL_FRAMES {
            assert!(rig.send(&format!("queued {i:02}")).is_err());
        }
        let queued: Vec<[u8; 16]> = rig.alice_waiting().iter().map(|r| r.message_id).collect();
        assert_eq!(queued.len(), SEND_DIAL_FRAMES);
        assert!(queued
            .iter()
            .all(|mid| alice_record(rig, mid).is_some_and(|r| r.unsent)));
        rig.set_mode(UP);
        queued
    }

    /// The new message's row among those waiting (not one of `queued`).
    fn new_row(rig: &Rig, queued: &[[u8; 16]]) -> [u8; 16] {
        rig.alice_waiting()
            .into_iter()
            .find(|row| !queued.contains(&row.message_id))
            .expect("the new one waits")
            .message_id
    }

    /// A dial whose first link (the earlier messages) broke once Bob took
    /// them, before its last link (the new message) went out: the earlier
    /// ones may have arrived and are no longer unsent, but the new message
    /// never left this computer: it stays unsent, and its words never say
    /// it may already be there.
    #[test]
    fn a_new_message_behind_an_earlier_link_that_broke_never_may_have_arrived() {
        use super::super::ext::{MAY_HAVE_ARRIVED, QUEUED_PREFIX};
        let rig = Rig::new(0xF4);
        let queued = sixteen_queued(&rig);
        rig.faults.break_after_write.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        let err = rig.send("the new one").unwrap_err();
        assert_eq!(rig.faults.message_dials()[before..], [16], "its first link");
        assert!(err.starts_with(QUEUED_PREFIX), "{err}");
        assert!(!err.starts_with(MAY_HAVE_ARRIVED), "{err}");
        assert_eq!(
            rig.bob_inbox().len(),
            1 + SEND_DIAL_FRAMES,
            "the earlier ones"
        );
        assert!(
            alice_record(&rig, &new_row(&rig, &queued)).is_some_and(|r| r.unsent),
            "it never left this computer"
        );
        assert!(
            queued
                .iter()
                .all(|mid| alice_record(&rig, mid).is_some_and(|r| !r.unsent)),
            "they may have left this computer"
        );

        rig.send("later").unwrap();
        assert_eq!(rig.bob_inbox().len(), SEND_DIAL_FRAMES + 3, "one copy each");
        assert_eq!(rig.alice_pending(), 0);
    }

    /// A dial whose first link (the earlier messages) was answered, and
    /// whose last link (the new message) could not connect: Bob took the
    /// earlier ones, although their answers are not told, so they are no
    /// longer unsent; the new message never left this computer.
    #[test]
    fn earlier_messages_on_a_link_answered_before_a_later_one_failed_are_not_unsent() {
        use super::super::ext::{MAY_HAVE_ARRIVED, QUEUED_PREFIX};
        let rig = Rig::new(0xF6);
        let queued = sixteen_queued(&rig);
        rig.faults.down_after_answer.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        let err = rig.send("the new one").unwrap_err();
        assert_eq!(rig.faults.message_dials()[before..], [16, 1], "both links");
        assert!(err.starts_with(QUEUED_PREFIX), "{err}");
        assert!(!err.starts_with(MAY_HAVE_ARRIVED), "{err}");
        assert_eq!(rig.bob_inbox().len(), 1 + SEND_DIAL_FRAMES);
        assert!(
            alice_record(&rig, &new_row(&rig, &queued)).is_some_and(|r| r.unsent),
            "it never left this computer"
        );
        assert!(
            queued
                .iter()
                .all(|mid| alice_record(&rig, mid).is_some_and(|r| !r.unsent)),
            "Bob took them"
        );

        rig.set_mode(UP);
        rig.send("later").unwrap();
        assert_eq!(rig.bob_inbox().len(), SEND_DIAL_FRAMES + 3, "one copy each");
        assert_eq!(rig.alice_pending(), 0);
    }

    /// The earlier messages on links of their own (the new message failed
    /// before its dial), more than one link takes: the first was answered,
    /// the second could not connect. Bob took those of the first: they are
    /// no longer unsent (nor, as one flag stands for the dial's rows, the
    /// one on the link that failed: the safe side).
    #[test]
    fn earlier_messages_on_their_own_links_answered_before_one_failed_are_not_unsent() {
        let rig = Rig::new(0xF8);
        sixteen_queued(&rig);
        rig.set_mode(DOWN);
        assert!(rig.send("one more").is_err());
        let queued: Vec<[u8; 16]> = rig.alice_waiting().iter().map(|r| r.message_id).collect();
        assert_eq!(queued.len(), SEND_DIAL_FRAMES + 1);
        rig.set_mode(UP);
        rig.faults.down_after_answer.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        let err = rig.send("bad\u{1b}[31mtext").unwrap_err();
        assert!(err.starts_with("NOT SENT: "), "{err}");
        assert_eq!(
            rig.faults.message_dials()[before..],
            [16, 1],
            "links of their own"
        );
        assert_eq!(rig.bob_inbox().len(), 1 + SEND_DIAL_FRAMES);
        assert!(
            queued
                .iter()
                .all(|mid| alice_record(&rig, mid).is_some_and(|r| !r.unsent)),
            "Bob took the first link's"
        );

        rig.set_mode(UP);
        rig.send("later").unwrap();
        assert_eq!(rig.bob_inbox().len(), SEND_DIAL_FRAMES + 3, "one copy each");
        assert_eq!(rig.alice_pending(), 0);
    }

    /// A send's check that failed with raven-node's word that frames may
    /// have gone (its route hints and update exchange go first) carried
    /// none of the message: it never left this computer, and the words never
    /// say it may already be there.
    #[test]
    fn a_failed_check_never_makes_the_message_one_that_may_have_arrived() {
        use super::super::ext::{MAY_HAVE_ARRIVED, QUEUED_PREFIX};
        let rig = Rig::new(0xEF);
        rig.send("hello").unwrap();
        rig.faults.break_probes.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        let err = rig.send("never went").unwrap_err();
        assert!(err.starts_with(QUEUED_PREFIX), "{err}");
        assert!(
            err.contains(raven_core::outbox::FRAMES_MAY_HAVE_GONE),
            "the check's own word: {err}"
        );
        assert!(!err.contains(MAY_HAVE_ARRIVED), "{err}");
        assert_eq!(rig.faults.message_dials().len(), before, "no message dial");
        assert_eq!(rig.bob_inbox(), vec!["hello"]);
        let waiting = rig.alice_waiting();
        assert_eq!(waiting.len(), 1, "queued");
        assert!(alice_record(&rig, &waiting[0].message_id).is_some_and(|r| r.unsent));
    }

    /// T13 (b): a send held the friend's send lock across every Tor dial,
    /// so raven-node's outbox could not record what it got back (and the
    /// ACKs we owe the friend backed off) while it ran. The lock is held for
    /// the store work only, as the outbox holds it: free while a message
    /// dial runs.
    #[test]
    fn the_send_lock_is_free_while_a_message_dial_runs() {
        let rig = Rig::new(0xAA);
        rig.send("hello").unwrap();
        rig.send("second").unwrap();
        let free = rig.faults.lock_free.lock().unwrap().clone();
        assert_eq!(free, [true, true], "free during each message dial");
    }

    /// Review C-time-deadlines-1: a message the contact read and refused
    /// stays prepared, and its route record says it was written. Read past
    /// its deadline, as a later send that gives it up reads it (the live
    /// records no longer list it), it did leave this computer. A prepared row
    /// without that mark still never left; a queued one did, unless unsent.
    #[test]
    fn a_message_read_and_refused_is_not_never_sent_once_it_expires() {
        // The envelope's deadline, not the long horizon's (as below).
        raven_core::horizon::set_lab_horizon_for_this_thread(Some(false));
        let rig = Rig::new(0x99);
        rig.send("hello").unwrap();
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        let queued = rig.send("read and refused").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        let bob = rig.bob.public_key_bytes();
        let mut rows = IndexedSessionStore::open(rig.a.path())
            .unwrap()
            .pending_endpoint_outbound_for_recipient(Some(&bob))
            .unwrap();
        assert_eq!(rows.len(), 1, "still prepared");
        let row = rows.remove(0);
        let expired = envelope_expiry(&row.immutable_envelope_bytes);
        assert!(
            raven_core::outbox::object_route_records(rig.a.path(), expired)
                .unwrap()
                .is_empty()
        );
        let evidence = raven_core::outbox::object_route_evidence(rig.a.path(), expired).unwrap();
        let record = evidence.get(&row.message_id);
        assert!(record.is_some_and(|r| r.written), "{record:?}");
        assert!(!never_left_computer(false, record));
        assert!(never_left_computer(false, None));
        assert!(!never_left_computer(true, None));
        // With raven-node down `raven status` reads the store: read and
        // refused, it may have arrived (review FU-4), never "will not be
        // sent".
        assert_eq!(
            super::super::ext::waiting_messages_line(rig.a.path(), expired).as_deref(),
            Some("Waiting messages: none (1 was not confirmed in time and may have arrived).")
        );
        raven_core::horizon::set_lab_horizon_for_this_thread(None);
    }

    /// A rig whose "stuck on the old session" is queued under a session a
    /// newer confirmed one (a re-pair) superseded, and whose peer refuses
    /// that row's retry once (it lost that session).
    fn superseded_rig(seed: u8) -> Rig {
        let rig = superseded_rig_on(seed, DialCarrier::Lan);
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        rig
    }

    /// The same over `carrier`, with no fault set.
    fn superseded_rig_on(seed: u8, carrier: DialCarrier) -> Rig {
        let rig = Rig::on(seed, carrier);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let queued = rig.send("stuck on the old session").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        rig.set_mode(UP);
        re_pair(&rig);
        rig
    }

    /// A newer confirmed session with Bob (a re-pair): the rows of the
    /// sessions before it are an older session's.
    fn re_pair(rig: &Rig) {
        std::thread::sleep(Duration::from_millis(20));
        let old_sessions = rig.alice_sessions();
        let bob_bundle = local_bundle(rig.b.path(), &rig.bob).unwrap();
        let (init, key) =
            create_initiator_pair_init(rig.a.path(), &rig.alice, &bob_bundle).unwrap();
        let a_bundle = local_bundle(rig.a.path(), &rig.alice).unwrap();
        let replies = dispatch_frame(
            rig.b.path(),
            &rig.bob,
            &a_bundle,
            &rig.alice.public_key_bytes(),
            &wrap_pair_init(&rig.alice, &init).unwrap(),
        )
        .unwrap();
        let response = first_pair_response(&replies).expect("PairResponse");
        IndexedSessionStore::open(rig.a.path())
            .unwrap()
            .confirm_verified_pair_response(&key, &init, &response, now_ms())
            .unwrap();
        assert_eq!(rig.alice_sessions(), old_sessions + 1);
    }

    /// A row sealed under a session the reachable peer refuses, while a newer
    /// confirmed session exists, can never be delivered: without the long
    /// horizon it is abandoned (marked failed) instead of blocking every
    /// send until its envelope expires.
    #[test]
    fn row_on_a_superseded_session_that_the_peer_refuses_is_abandoned() {
        let _horizon = HorizonOn::set(false);
        let rig = superseded_rig(0x84);
        rig.send("on the new session")
            .expect("not blocked by the stale row");
        assert_eq!(rig.alice_pending(), 0);
        let history = rig.alice_history();
        assert!(
            history
                .iter()
                .any(|(body, state)| body == "stuck on the old session" && state == "failed"),
            "{history:?}"
        );
        assert_eq!(rig.bob_inbox(), vec!["hello", "on the new session"]);
    }

    /// T10 (4), Tor messaging audit 2026-11: with the long horizon on, that
    /// row waits instead (parked), and is sealed again into the current
    /// session and delivered: it was marked failed ("send it again").
    #[test]
    fn row_on_a_superseded_session_that_the_peer_refuses_waits_with_the_horizon() {
        let _horizon = HorizonOn::set(true);
        let rig = superseded_rig(0x8e);
        rig.send("on the new session")
            .expect("not blocked by the stale row");
        let history = rig.alice_history();
        assert!(
            !history.iter().any(|(_, state)| state == "failed"),
            "{history:?}"
        );
        rig.send("later").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec![
                "hello",
                "later",
                "on the new session",
                "stuck on the old session"
            ]
        );
        assert_eq!(rig.alice_pending(), 0);
    }

    /// A message of an older session goes on a link of its own: one whose
    /// link broke once the friend took it may have arrived (queued while the
    /// friend could not be reached, it was unsent), and the new message,
    /// which never went out behind it, still never left this computer.
    #[test]
    fn an_older_sessions_message_whose_own_link_broke_after_the_write_is_not_unsent() {
        use super::super::ext::{MAY_HAVE_ARRIVED, QUEUED_PREFIX};
        let rig = superseded_rig_on(0xE9, DialCarrier::Lan);
        let old = rig.alice_waiting().remove(0).message_id;
        assert!(alice_record(&rig, &old).is_some_and(|r| r.unsent));
        rig.faults.break_after_write.store(1, Ordering::SeqCst);

        let err = rig.send("on the new session").unwrap_err();
        assert!(err.starts_with(QUEUED_PREFIX), "{err}");
        assert!(
            !err.contains(MAY_HAVE_ARRIVED),
            "its own frames never went: {err}"
        );
        assert_eq!(rig.bob_inbox(), vec!["hello", "stuck on the old session"]);
        assert!(
            alice_record(&rig, &old).is_some_and(|r| !r.unsent),
            "it may have left this computer"
        );
        let new = rig
            .alice_waiting()
            .into_iter()
            .find(|row| row.message_id != old)
            .expect("the new one waits")
            .message_id;
        assert!(
            alice_record(&rig, &new).is_some_and(|r| r.unsent),
            "it never left this computer"
        );

        rig.send("later").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec![
                "hello",
                "later",
                "on the new session",
                "stuck on the old session"
            ]
        );
        assert_eq!(rig.alice_pending(), 0);
    }

    /// A prepared message no carrier ever wrote, as its route record says
    /// (the record started over), of an older session: it goes on a link of
    /// its own, which broke once Bob took it. Handed to the queue, it may
    /// have left this computer, so it is never called unsent (a queued row
    /// reads only that mark); the new message, which never went out behind
    /// it, still never left.
    #[test]
    fn an_older_sessions_prepared_message_whose_own_link_broke_is_not_unsent() {
        use super::super::ext::{MAY_HAVE_ARRIVED, QUEUED_PREFIX};
        let rig = Rig::new(0xFA);
        rig.send("hello").unwrap();
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        let _ = rig.send("prepared").unwrap_err();
        let row = rig.alice_waiting().remove(0);
        assert_eq!(row.state, raven_core::EndpointOutboxState::Prepared);
        clear_object_routes(rig.a.path(), &[row.message_id]).unwrap();
        record_object_routes(
            rig.a.path(),
            &row.message_id,
            &rig.bob.public_key_bytes(),
            CarrierChoice::Auto,
            &[],
            now_ms() + 3_600_000,
            now_ms(),
        )
        .unwrap();
        assert!(alice_record(&rig, &row.message_id).is_some_and(|r| !r.written && !r.unsent));
        re_pair(&rig);
        rig.faults.break_after_write.store(1, Ordering::SeqCst);
        let before = rig.faults.message_dials().len();

        let err = rig.send("on the new session").unwrap_err();
        assert_eq!(rig.faults.message_dials()[before..], [1], "its own link");
        assert!(err.starts_with(QUEUED_PREFIX), "{err}");
        assert!(!err.starts_with(MAY_HAVE_ARRIVED), "{err}");
        assert_eq!(rig.bob_inbox(), vec!["hello", "prepared"]);
        let old = rig
            .alice_waiting()
            .into_iter()
            .find(|r| r.message_id == row.message_id)
            .expect("it still waits");
        assert_eq!(
            old.state,
            raven_core::EndpointOutboxState::Queued,
            "handed to the queue"
        );
        assert!(
            alice_record(&rig, &row.message_id).is_some_and(|r| !r.unsent),
            "it may have left this computer"
        );
        let new = new_row(&rig, &[row.message_id]);
        assert!(
            alice_record(&rig, &new).is_some_and(|r| r.unsent),
            "it never left this computer"
        );

        rig.send("later").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec!["hello", "later", "on the new session", "prepared"]
        );
        assert_eq!(rig.alice_pending(), 0);
    }

    /// Over Tor, a message of an older session whose first try closed after
    /// the write, and whose second try could not get through: the link was
    /// lost, never the friend's refusal of that session, so it waits (it may
    /// have arrived) and is not marked failed. Before, the second try's
    /// failure was the one told; the first try's close must not end it now.
    #[test]
    fn over_tor_an_older_sessions_message_whose_link_was_lost_after_the_write_waits() {
        let _horizon = HorizonOn::set(false);
        let rig = superseded_rig_on(0xEC, DialCarrier::Onion);
        let old = rig.alice_waiting().remove(0).message_id;
        rig.faults.close_after_write.store(1, Ordering::SeqCst);
        rig.faults
            .down_after_write_fault
            .store(true, Ordering::SeqCst);

        let err = rig.send("on the new session").unwrap_err();
        assert!(err.starts_with(super::super::ext::QUEUED_PREFIX), "{err}");
        // The new message was not dialled: the link was lost at the older
        // message's, whose close is no refusal (and never this one's).
        assert!(err.contains(LINK_LOST_CODE), "{err}");
        assert_eq!(
            super::super::ext::classify_cause(&err),
            super::super::ext::Cause::NotReachable,
            "{err}"
        );
        assert!(err.contains("was lost partway through this send"), "{err}");
        assert!(!err.contains("refused"), "{err}");
        let history = rig.alice_history();
        assert!(
            !history.iter().any(|(_, state)| state == "failed"),
            "{history:?}"
        );
        assert!(
            rig.alice_waiting().iter().any(|row| row.message_id == old),
            "it still waits"
        );
        assert!(
            alice_record(&rig, &old).is_some_and(|r| !r.unsent),
            "it may have left this computer"
        );

        rig.faults
            .down_after_write_fault
            .store(false, Ordering::SeqCst);
        rig.set_mode(UP);
        rig.send("later").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec![
                "hello",
                "later",
                "on the new session",
                "stuck on the old session"
            ]
        );
        assert_eq!(rig.alice_pending(), 0);
    }

    /// C (ash side): a queued message whose ACK already came back another way
    /// (raven-node's outbox, or the peer pushing it) is recorded as delivered
    /// by the next send and never dialled again, and the new message goes out
    /// behind it as usual.
    #[test]
    fn a_queued_message_already_acknowledged_is_not_dialled_again() {
        let rig = Rig::new(0x8a);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let queued = rig.send("acked elsewhere").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        // Bob got the exact bytes some other way; his ACK reaches Alice's store
        // without touching the row (the F8 race).
        let row = rig.alice_waiting().remove(0);
        let a_bundle = local_bundle(rig.a.path(), &rig.alice).unwrap();
        let ack = dispatch_frame(
            rig.b.path(),
            &rig.bob,
            &a_bundle,
            &rig.alice.public_key_bytes(),
            &row.immutable_envelope_bytes,
        )
        .unwrap()
        .into_iter()
        .find(|f| Envelope::unpack(f).is_some())
        .unwrap();
        let key = IndexedSessionStore::open(rig.a.path())
            .unwrap()
            .record_key_for_session_id(&row.session_id)
            .unwrap()
            .unwrap();
        let bob_cert = local_bundle(rig.b.path(), &rig.bob).unwrap().cert;
        IndexedSessionStore::open(rig.a.path())
            .unwrap()
            .accept_ack_envelope(&key, &ack, &bob_cert, false, now_ms())
            .unwrap();
        // Bob is still down: the next send must not dial (or wait on) the
        // delivered row, and queues its own text.
        let err = rig.send("next").unwrap_err();
        assert!(err.starts_with("not delivered yet"), "{err}");
        assert!(!err.contains("earlier message"), "{err}");
        assert!(rig
            .alice_history()
            .iter()
            .any(|(body, state)| body == "acked elsewhere" && state == "delivered"));
        assert_eq!(rig.alice_pending(), 1, "only the new message is queued");
    }

    /// D(b) (ash side): an earlier message the store refuses only because the
    /// clock stepped back (it is dated ahead of now) is kept, not given up as
    /// expired, and the next send says why.
    #[test]
    fn an_earlier_message_dated_ahead_of_the_clock_is_kept_not_expired() {
        let rig = Rig::new(0x8c);
        rig.send("hello").unwrap();
        // Stage a message sealed 10 minutes "in the future" (a fast clock that
        // was corrected since), its dial failing.
        let ahead = now_ms() + 10 * 60_000;
        let (cert, registry) = ensure_local_device_cert(rig.a.path(), &rig.alice).unwrap();
        let device =
            AuthorizedEndpointDevice::authorize(&cert, &rig.alice, &registry, ahead).unwrap();
        let bob = rig.bob.public_key_bytes();
        let mut store = IndexedSessionStore::open(rig.a.path()).unwrap();
        let key = store
            .find_confirmed_session_for_peer(&bob)
            .unwrap()
            .unwrap();
        let session = store.session_id_for_record_key(&key).unwrap();
        let end = store.session_expires_at(&key).unwrap();
        let a_dir = rig.a.path().to_path_buf();
        let _ = store.send_message_envelope(
            &key,
            "from a fast clock",
            &device,
            ahead,
            (ahead + 3_600_000).min(end),
            ahead,
            &mut rand::rngs::OsRng,
            &mut |d: &[u8; 32], bytes: &[u8]| {
                let env = Envelope::unpack(bytes).unwrap();
                raven_core::ensure_outbound_queued_history(
                    &a_dir,
                    &bob,
                    &session,
                    d,
                    &env.message_id,
                    ahead,
                    Some("from a fast clock"),
                )
                .unwrap();
                Err(())
            },
        );
        drop(store);
        assert_eq!(rig.alice_pending(), 1);
        let err = rig.send("now").unwrap_err();
        assert!(err.starts_with("NOT SENT: an earlier message"), "{err}");
        assert!(err.contains("ENDPOINT_NOT_CURRENTLY_VALID"), "{err}");
        assert!(err.contains("did the clock change"), "{err}");
        assert_eq!(rig.alice_pending(), 1, "kept, not abandoned");
        assert!(rig
            .alice_history()
            .iter()
            .any(|(body, state)| body == "from a fast clock" && state == "queued"));
    }

    /// Review of the follow-up, L1: a profile picture's offer staged for a
    /// verified friend whose dial failed (a prepared row), then the contact
    /// is a verified friend no longer. The next `raven send` takes the
    /// staged offer up again and holds it, as the stage would refuse it
    /// now: it goes nowhere (handed to the outbox queue without a dial),
    /// and the new message still goes.
    #[test]
    fn an_earlier_picture_offer_to_a_contact_no_longer_verified_is_held() {
        use raven_core::attachment::blob::HANDLE_LEN;
        use raven_core::attachment::offer::Offer;
        let rig = Rig::new(0x8d);
        rig.send("hello").unwrap();
        let bob = rig.bob.public_key_bytes();
        let book = |pinned: bool| {
            let json = contacts_json(&bob);
            let json = if pinned {
                json.replace(r#""pinned":false"#, r#""pinned":true"#)
            } else {
                json
            };
            std::fs::write(rig.a.path().join("contacts.json"), json).unwrap();
        };
        book(true);
        let offer = Offer::no_profile([4; HANDLE_LEN], 1, 0)
            .unwrap()
            .encode()
            .unwrap();
        let now = now_ms();
        let (cert, registry) = ensure_local_device_cert(rig.a.path(), &rig.alice).unwrap();
        let device =
            AuthorizedEndpointDevice::authorize(&cert, &rig.alice, &registry, now).unwrap();
        let mut store = IndexedSessionStore::open(rig.a.path()).unwrap();
        let key = store
            .find_confirmed_session_for_peer(&bob)
            .unwrap()
            .unwrap();
        let session = store.session_id_for_record_key(&key).unwrap();
        let end = store.session_expires_at(&key).unwrap();
        let a_dir = rig.a.path().to_path_buf();
        let _ = store.send_message_envelope(
            &key,
            &offer,
            &device,
            now,
            (now + 3_600_000).min(end),
            now,
            &mut rand::rngs::OsRng,
            &mut |d: &[u8; 32], bytes: &[u8]| {
                let env = Envelope::unpack(bytes).unwrap();
                raven_core::ensure_outbound_queued_history(
                    &a_dir,
                    &bob,
                    &session,
                    d,
                    &env.message_id,
                    now,
                    Some(&offer),
                )
                .unwrap();
                Err(())
            },
        );
        drop(store);
        assert_eq!(rig.alice_pending(), 1, "the offer waits, prepared");
        book(false);
        let sent = rig.send("next");
        let inbox = rig.bob_inbox();
        assert!(sent.is_ok(), "{sent:?}");
        assert!(inbox.iter().any(|t| t == "next"), "{inbox:?}");
        assert!(
            !inbox.iter().any(|t| t.starts_with("RVNATT/")),
            "the offer reached a contact no longer verified"
        );
        assert_eq!(rig.alice_pending(), 1, "the offer waits, held");
    }

    /// Alice's book with Bob, verified (`pinned`) or not.
    fn book_with_bob(rig: &Rig, pinned: bool) {
        let json = contacts_json(&rig.bob.public_key_bytes());
        let json = if pinned {
            json.replace(r#""pinned":false"#, r#""pinned":true"#)
        } else {
            json
        };
        std::fs::write(rig.a.path().join("contacts.json"), json).unwrap();
    }

    /// The look of `raven lab picture-send` for the verified friend Bob
    /// (a session with him already): his offer, made at `now`.
    fn picture_look_for_bob(rig: &Rig, now: u64) -> Vec<raven_core::attachment::picture::ToSend> {
        use raven_core::attachment::{jpeg, peers, picture};
        let a = rig.a.path();
        book_with_bob(rig, true);
        peers::note(a, &rig.bob.public_key_bytes(), true, now).unwrap();
        picture::set_mine(a, &jpeg::flat(64, false), &jpeg::flat(32, false), now).unwrap();
        picture::pass(a, now).unwrap()
    }

    /// `raven lab picture-send`'s sends (`picture_lab::send_offers`) of
    /// `due`, each over the real send to the stand-in Bob, with `before`
    /// run right before it (after the loop's own check). The errors the
    /// sends gave back, and how many sends ran.
    fn send_picture_offers(
        rig: &Rig,
        due: Vec<raven_core::attachment::picture::ToSend>,
        before: &dyn Fn(),
    ) -> (Vec<String>, usize) {
        let contacts = super::super::load_contacts(rig.a.path()).unwrap();
        let errors = std::cell::RefCell::new(Vec::new());
        let sends = std::cell::Cell::new(0);
        super::super::picture_lab::send_offers(
            rig.a.path(),
            due,
            &contacts,
            &|_| Ok(()),
            &|_: &(), offer: &str| {
                sends.set(sends.get() + 1);
                before();
                let sent = rig.send(offer);
                if let Err(e) = &sent {
                    errors.borrow_mut().push(e.clone());
                }
                sent.map(|()| DialRoute {
                    carrier: rig.carrier,
                    dial: rig.route.clone(),
                })
            },
        );
        (errors.into_inner(), sends.get())
    }

    /// The next message index Alice's session with Bob would seal.
    fn alice_next_index(rig: &Rig) -> u64 {
        let mut store = IndexedSessionStore::open(rig.a.path()).unwrap();
        let key = store
            .find_confirmed_session_for_peer(&rig.bob.public_key_bytes())
            .unwrap()
            .unwrap();
        store.message_send_next_index(&key).unwrap()
    }

    /// Review of the follow-up, weak tests: Bob stopped being a verified
    /// friend after the look made his picture offer. The loop asks again
    /// right before the send: the send never starts, no message is sealed
    /// and none noted, nothing reaches Bob, and Bob, verified again, is
    /// due an offer at the next look.
    #[test]
    fn a_picture_offer_is_not_sent_to_a_contact_unverified_since_the_look() {
        use raven_core::attachment::picture;
        use raven_core::attachment_gate as gate;
        gate::set_lab_attachments_for_this_thread(Some(true));
        gate::set_lab_pictures_for_this_thread(Some(true));
        let rig = Rig::new(0x8e);
        rig.send("hello").unwrap();
        let (a, bob) = (rig.a.path(), rig.bob.public_key_bytes());
        let now = now_ms();
        let due = picture_look_for_bob(&rig, now);
        let seq = due.first().map(|d| d.seq);
        book_with_bob(&rig, false);
        let index_before = alice_next_index(&rig);
        let (errors, sends) = send_picture_offers(&rig, due, &|| {});
        let index_after = alice_next_index(&rig);
        let noted = seq.is_some_and(|seq| picture::offer_has_message(a, &bob, seq));
        let inbox = rig.bob_inbox();
        book_with_bob(&rig, true);
        let again = picture::pass(a, now + 1).unwrap();
        gate::set_lab_pictures_for_this_thread(None);
        gate::set_lab_attachments_for_this_thread(None);
        assert!(seq.is_some(), "the look made an offer for Bob");
        assert_eq!(
            index_after, index_before,
            "a message was sealed for the offer"
        );
        assert!(!noted, "a message id was noted for the offer");
        assert!(!inbox.iter().any(|t| t.starts_with("RVNATT/")), "{inbox:?}");
        assert_eq!(again.len(), 1, "Bob, verified again, is due an offer");
        assert_eq!((sends, errors.len()), (0, 0), "{errors:?}");
    }

    /// Review of the follow-up, L2: Bob stops being a verified friend after
    /// the loop's check, right before his offer's send, so the send notes
    /// the offer's message id and the stage then refuses it. Nothing
    /// reaches Bob, and the picture's record does not wait for a message
    /// that was never made: verified again, Bob is due an offer at the next
    /// look.
    #[test]
    fn a_picture_offer_the_stage_refused_leaves_the_friend_due_again() {
        use raven_core::attachment::picture;
        use raven_core::attachment_gate as gate;
        gate::set_lab_attachments_for_this_thread(Some(true));
        gate::set_lab_pictures_for_this_thread(Some(true));
        let rig = Rig::new(0x8f);
        rig.send("hello").unwrap();
        let (a, bob) = (rig.a.path(), rig.bob.public_key_bytes());
        let now = now_ms();
        let due = picture_look_for_bob(&rig, now);
        let seq = due.first().map(|d| d.seq);
        let (errors, sends) = send_picture_offers(&rig, due, &|| book_with_bob(&rig, false));
        let noted = seq.is_some_and(|seq| picture::offer_has_message(a, &bob, seq));
        let inbox = rig.bob_inbox();
        book_with_bob(&rig, true);
        let again = picture::pass(a, now + 1).unwrap();
        gate::set_lab_pictures_for_this_thread(None);
        gate::set_lab_attachments_for_this_thread(None);
        assert!(seq.is_some(), "the look made an offer for Bob");
        assert_eq!((sends, errors.len()), (1, 1), "{errors:?}");
        assert!(
            raven_core::chat_history::is_not_a_friend_refusal(&errors[0]),
            "{}",
            errors[0]
        );
        assert!(
            noted,
            "the send noted the offer's id before the stage refused it"
        );
        assert!(!inbox.iter().any(|t| t.starts_with("RVNATT/")), "{inbox:?}");
        assert_eq!(again.len(), 1, "Bob, verified again, is due an offer");
    }

    /// First contact: the PairInit itself is refused silently (the stranger case,
    /// the peer logs "peer is not a local contact" and says nothing on the wire).
    /// The error must name the likely cause.
    #[test]
    fn silently_refused_pair_init_names_the_missing_contact() {
        let rig = Rig::new(0x86);
        rig.set_mode(REFUSE_ALL);
        let err = rig.send("hello").unwrap_err();
        assert!(
            err.starts_with("NOT SENT: Peer did not accept your first message"),
            "{err}"
        );
        assert!(
            err.contains("most often Peer has not added you as a contact yet"),
            "{err}"
        );
        assert!(err.contains("ask them to add you"), "{err}");
        assert!(err.contains("Nothing was queued"), "{err}");
        assert!(
            err.contains("PEER_CLOSED"),
            "the raw text stays at the end: {err}"
        );
        // The sentence itself must not repeat the daemon's "a retry is safe": a
        // retry does nothing until they add you. Only the raw tail keeps it.
        let sentence = err.split("(technical:").next().unwrap();
        assert!(!sentence.contains("retry is safe"), "{err}");
        assert!(!err.contains("status delivered"), "{err}");
        assert_eq!(rig.alice_sessions(), 0);
    }

    /// Concurrent `ash send`s from one profile used to interleave: two first
    /// contacts each ran PairInit and left two sessions (the pair then stayed
    /// wedged), and a burst fought over the single outstanding-message slot, so
    /// some of the texts were lost. Serialised per peer, every send succeeds on
    /// the one session the first of them created.
    #[test]
    fn concurrent_first_contact_sends_share_one_session_and_all_deliver() {
        let rig = Arc::new(Rig::new(0x88));
        const N: usize = 6;
        let barrier = Arc::new(std::sync::Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|i| {
                let (rig, barrier) = (rig.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    rig.send(&format!("burst {i}"))
                })
            })
            .collect();
        let results: Vec<Result<(), String>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        for (i, r) in results.iter().enumerate() {
            assert!(r.is_ok(), "send {i}: {r:?}");
        }
        assert_eq!(rig.alice_sessions(), 1, "exactly one PairInit may have won");
        let expected: Vec<String> = {
            let mut v: Vec<String> = (0..N).map(|i| format!("burst {i}")).collect();
            v.sort();
            v
        };
        assert_eq!(rig.bob_inbox(), expected);
        assert_eq!(rig.alice_pending(), 0);
    }

    /// A burst of concurrent sends overflows the peer's per-source handshake cap
    /// and the listener hangs up *during the handshake*: none of our frames got
    /// through, so the PairInit dial and the message dial are repeated (like the
    /// RLB1 probe) instead of reporting a failed dial or leaving the text queued.
    #[test]
    fn pair_init_and_message_dials_shed_at_the_handshake_are_retried() {
        let rig = Rig::new(0x8a);
        // First contact: the PairInit dial is shed once, then goes through.
        rig.faults.shed_frame_dials.store(1, Ordering::SeqCst);
        rig.send("hello")
            .expect("a shed PairInit dial is retried, not reported");
        assert_eq!(rig.faults.shed_frame_dials.load(Ordering::SeqCst), 0);
        assert_eq!(rig.alice_sessions(), 1, "one PairInit, not one per attempt");
        // The message dial is shed twice, then goes through.
        rig.faults.shed_frame_dials.store(2, Ordering::SeqCst);
        rig.send("second")
            .expect("a shed message dial is retried, not queued");
        assert_eq!(rig.faults.shed_frame_dials.load(Ordering::SeqCst), 0);
        assert_eq!(rig.alice_pending(), 0, "delivered, not left queued");
        assert_eq!(rig.bob_inbox(), vec!["hello", "second"]);
        assert!(
            rig.alice_history()
                .iter()
                .all(|(_, state)| state != "failed"),
            "{:?}",
            rig.alice_history()
        );
    }

    /// A reachable peer whose dials keep failing at the transport (shed at the
    /// handshake more often than the dial retries) queues each message behind
    /// the last instead of refusing the next one; once the link recovers, the
    /// next send delivers everything.
    #[test]
    fn transport_failures_on_a_reachable_peer_queue_messages_behind_each_other() {
        let rig = Rig::new(0x91);
        rig.send("hello").unwrap();
        rig.faults.shed_frame_dials.store(1_000, Ordering::SeqCst);
        let one = rig.send("one").unwrap_err();
        assert!(one.starts_with("not delivered yet"), "{one}");
        let two = rig.send("two").unwrap_err();
        assert!(
            two.starts_with("not delivered yet"),
            "queued too, not refused: {two}"
        );
        assert_eq!(rig.alice_pending(), 2);
        rig.faults.shed_frame_dials.store(0, Ordering::SeqCst);
        rig.send("three").unwrap();
        assert_eq!(rig.bob_inbox(), vec!["hello", "one", "three", "two"]);
        assert_eq!(rig.alice_pending(), 0);
    }

    /// A message the peer refused stays prepared. When the peer is then
    /// unreachable, the next send hands that row to the outbox queue (no
    /// dial) and queues its own text behind it, instead of failing with a
    /// false "another send is still running".
    #[test]
    fn an_earlier_prepared_row_is_queued_not_blocking_while_the_peer_is_down() {
        let rig = Rig::new(0x93);
        rig.send("hello").unwrap();
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        let refused = rig.send("refused once").unwrap_err();
        assert!(!refused.contains("still running"), "{refused}");
        let prepared = IndexedSessionStore::open(rig.a.path())
            .unwrap()
            .pending_endpoint_outbound_for_recipient(Some(&rig.bob.public_key_bytes()))
            .unwrap();
        assert_eq!(prepared.len(), 1, "the refused message is still prepared");

        rig.set_mode(DOWN);
        let queued = rig.send("while down").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        assert!(!queued.contains("still running"), "{queued}");
        assert_eq!(rig.alice_pending(), 2, "both wait, in order");
        let still_prepared = IndexedSessionStore::open(rig.a.path())
            .unwrap()
            .pending_endpoint_outbound_for_recipient(Some(&rig.bob.public_key_bytes()))
            .unwrap();
        assert!(
            still_prepared.is_empty(),
            "handed to the queue, not left prepared"
        );

        rig.set_mode(UP);
        rig.send("back").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec!["back", "hello", "refused once", "while down"]
        );
    }

    fn alice_record(rig: &Rig, mid: &[u8; 16]) -> Option<raven_core::outbox::ObjectRoutes> {
        raven_core::outbox::object_route_records(rig.a.path(), now_ms())
            .unwrap()
            .remove(mid)
    }

    /// A new message's route record is written with its row, before its
    /// dial. A program that ends during the dial (iOS ending the app, a quit
    /// in the middle of a send) then leaves a row raven-node's outbox can
    /// send over every carrier the send allowed; a row without a record is
    /// tried on the same network only (2026-11-15: an iPhone on mobile data,
    /// the app ended during a burst, the message in flight waited for good).
    /// A message the send itself delivers leaves no record behind (the file
    /// holds 256 at most), and one that ends queued keeps its record.
    #[test]
    fn a_new_message_has_its_route_record_before_its_dial_and_none_once_delivered() {
        let rig = Rig::new(0xa7);
        rig.send("hello").unwrap();
        let during = rig.faults.recorded.lock().unwrap().clone();
        assert_eq!(during.last(), Some(&1), "while its dial ran: {during:?}");
        let records = || raven_core::outbox::object_route_records(rig.a.path(), now_ms()).unwrap();
        assert!(records().is_empty(), "delivered: {:?}", records().len());
        // The friend takes the next one and its receipt is lost: queued, and
        // its record stays for the outbox.
        rig.faults.drop_acks.store(1, Ordering::SeqCst);
        let _ = rig.send("no receipt").unwrap_err();
        let waiting = rig.alice_waiting();
        assert_eq!(waiting.len(), 1);
        assert!(alice_record(&rig, &waiting[0].message_id).is_some());
        assert_eq!(rig.faults.recorded.lock().unwrap().last(), Some(&1));
    }

    /// B-offline-lan-1 (any-network plan P2.R1), `raven send`'s side: a
    /// contact whose only route is a learned one (cutoff F7's guess at the
    /// address it last came from, for a contact added from an invite line,
    /// as `resolve_send_target` plans it) goes down `run_send`'s one-route
    /// LAN send. A message queued there while the contact is away records no
    /// copy of that address for raven-node's outbox, whose worker plans it
    /// again at each attempt through its own on-link filter (a recorded copy
    /// would be dialled on every retry, on any network). The app's side:
    /// tui/controller.rs's
    /// `a_message_queued_on_a_learned_route_alone_never_records_it`.
    #[test]
    fn a_cli_send_queued_on_a_learned_route_alone_never_records_it() {
        let rig = Rig::new(0xB7);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let guess = "192.168.1.44:7420".to_string();
        let target = super::super::SendTarget {
            routes: vec![DialRoute {
                carrier: DialCarrier::Lan,
                dial: guess.clone(),
            }],
            pub_hex: hex::encode(rig.bob.public_key_bytes()),
            listen: "127.0.0.1:0".into(),
            env_lan_dial: None,
            learned_lan_dials: vec![guess.clone()],
            unrecorded: vec![guess.clone()],
            learned_p2p: None,
            explicit_dial: false,
            lan_unsaved: true,
        };
        let queued = super::super::run_send(
            rig.a.path(),
            &rig.alice,
            &target,
            "while away",
            super::super::CarrierChoice::Auto,
        )
        .unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        let waiting = rig.alice_waiting();
        assert_eq!(waiting.len(), 1, "queued");
        let record = alice_record(&rig, &waiting[0].message_id).expect("recorded");
        assert!(
            !record.routes.iter().any(|r| r.dial == guess),
            "the learned route was recorded: {record:?}"
        );
        rig.set_mode(UP);
        rig.send("back").unwrap();
        assert_eq!(rig.bob_inbox(), vec!["back", "hello", "while away"]);
    }

    /// A prepared message whose own `--carrier` excludes this send's carrier is
    /// handed to the queue for its own carrier, not left blocking the lane: the
    /// new message still goes out.
    #[test]
    fn a_prepared_row_for_another_carrier_does_not_block_the_lane() {
        let rig = Rig::new(0x95);
        rig.send("hello").unwrap();
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        let _ = rig.send("internet only").unwrap_err();
        let row = rig.alice_waiting().remove(0);
        // A record keeps its first send's choice: start over as Internet.
        clear_object_routes(rig.a.path(), &[row.message_id]).unwrap();
        record_object_routes(
            rig.a.path(),
            &row.message_id,
            &rig.bob.public_key_bytes(),
            CarrierChoice::Internet,
            &[],
            now_ms() + 3_600_000,
            now_ms(),
        )
        .unwrap();
        rig.send("over lan").expect("the lane is free");
        assert_eq!(rig.bob_inbox(), vec!["hello", "over lan"]);
        let waiting = rig.alice_waiting();
        assert_eq!(waiting.len(), 1, "the internet-only message still waits");
        assert_eq!(
            waiting[0].state,
            raven_core::EndpointOutboxState::Queued,
            "handed to the queue, not prepared"
        );
        assert!(alice_record(&rig, &row.message_id).is_some_and(|r| r.unsent));
    }

    /// G4: each queued message keeps the carrier choice of its own send. A
    /// later send that redials an earlier queued row and fails on it re-notes
    /// that row, but never rewrites its choice: a `lan` row is not widened by
    /// a later auto send, and an auto row is not narrowed by a later `lan` one.
    #[test]
    fn each_queued_message_keeps_its_own_sends_carrier_choice() {
        for (seed, first, second) in [
            (0x99, CarrierChoice::Lan, CarrierChoice::Auto),
            (0x9b, CarrierChoice::Auto, CarrierChoice::Lan),
        ] {
            let rig = Rig::new(seed);
            rig.send("hello").unwrap();
            // Two messages queued behind each other, each by its own send.
            rig.faults.shed_frame_dials.store(1_000, Ordering::SeqCst);
            let one = rig.send_choosing("one", first).unwrap_err();
            assert!(one.starts_with("not delivered yet"), "{one}");
            let one_mid = rig.alice_waiting().remove(0).message_id;
            let two = rig.send_choosing("two", second).unwrap_err();
            assert!(two.starts_with("not delivered yet"), "{two}");
            let waiting: Vec<[u8; 16]> = rig.alice_waiting().iter().map(|r| r.message_id).collect();
            assert_eq!(waiting.len(), 2, "both queued");
            let two_mid = *waiting.iter().find(|m| **m != one_mid).unwrap();
            assert_eq!(alice_record(&rig, &one_mid).unwrap().choice, first);
            assert_eq!(alice_record(&rig, &two_mid).unwrap().choice, second);
            // The next send (the other kind) redials "one" first; the peer
            // refuses it, so that send re-notes it for the outbox, and its
            // own message waits too (T1 b: it was NOT SENT).
            rig.faults.shed_frame_dials.store(0, Ordering::SeqCst);
            rig.faults.refuse_messages.store(1, Ordering::SeqCst);
            let err = rig.send_choosing("three", second).unwrap_err();
            assert!(err.starts_with(super::super::ext::QUEUED_PREFIX), "{err}");
            assert_eq!(
                alice_record(&rig, &one_mid).unwrap().choice,
                first,
                "{seed:#x}: re-noted by a later send, still its own send's choice"
            );
            assert_eq!(alice_record(&rig, &two_mid).unwrap().choice, second);
        }
    }

    /// A message queued while the peer was down is "unsent" until a carrier
    /// writes it; `raven send` writing it (here refused after reading) clears it.
    #[test]
    fn a_cli_write_of_a_queued_message_clears_unsent() {
        let rig = Rig::new(0x97);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let _ = rig.send("queued while down").unwrap_err();
        let row = rig.alice_waiting().remove(0);
        assert!(alice_record(&rig, &row.message_id).is_some_and(|r| r.unsent));
        rig.set_mode(UP);
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        let _ = rig.send("next").unwrap_err();
        assert!(
            alice_record(&rig, &row.message_id).is_some_and(|r| !r.unsent),
            "the peer read the frames: not unsent any more"
        );
    }

    /// A prepared message the contact read and refused (its record says it
    /// was written), handed to the queue by a later send that cannot reach
    /// the contact, is not unsent: a queued row reads only that mark, and it
    /// did leave this computer. It goes once more when the contact is back.
    #[test]
    fn a_written_prepared_message_handed_to_the_queue_is_not_unsent() {
        let rig = Rig::new(0xF2);
        rig.send("hello").unwrap();
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        let refused = rig.send("read and refused").unwrap_err();
        assert!(refused.starts_with("not delivered yet"), "{refused}");
        let row = rig.alice_waiting().remove(0);
        assert_eq!(row.state, raven_core::EndpointOutboxState::Prepared);
        assert!(alice_record(&rig, &row.message_id).is_some_and(|r| r.written && !r.unsent));

        rig.set_mode(DOWN);
        let queued = rig.send("while away").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        let handed = rig
            .alice_waiting()
            .into_iter()
            .find(|r| r.message_id == row.message_id)
            .expect("still waiting");
        assert_eq!(
            handed.state,
            raven_core::EndpointOutboxState::Queued,
            "handed to the queue"
        );
        let record = alice_record(&rig, &row.message_id).expect("recorded");
        assert!(!record.unsent, "{record:?}");
        let evidence = raven_core::outbox::object_route_evidence(rig.a.path(), now_ms()).unwrap();
        assert!(!never_left_computer(true, evidence.get(&row.message_id)));

        rig.set_mode(UP);
        rig.send("back").unwrap();
        assert_eq!(
            rig.bob_inbox(),
            vec!["back", "hello", "read and refused", "while away"]
        );
    }

    /// Cutoff pack follow-up (FU-4 re-verify): with raven-node down, `raven
    /// status` reads the store. A message queued while the contact could not
    /// be reached is still "queued" past its deadline (the route evidence
    /// outlives the live record), so it "will not be sent", never "may have
    /// arrived"; once a carrier wrote it, it may have. The long horizon
    /// (on in release builds since 2026-10, when a message waits 7 days
    /// instead) is off on this thread, so the deadline is the envelope's.
    #[test]
    fn a_message_queued_while_unreachable_never_reads_as_sent_past_its_deadline() {
        raven_core::horizon::set_lab_horizon_for_this_thread(Some(false));
        let rig = Rig::new(0x9d);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let queued = rig.send("queued while down").unwrap_err();
        assert!(queued.starts_with("not delivered yet"), "{queued}");
        let row = rig.alice_waiting().remove(0);
        assert!(alice_record(&rig, &row.message_id).is_some_and(|r| r.unsent));
        let expired = envelope_expiry(&row.immutable_envelope_bytes);
        let line = |now: u64| super::super::ext::waiting_messages_line(rig.a.path(), now);
        assert!(
            line(now_ms()).is_some_and(|l| l.starts_with("Waiting messages: 1 (")),
            "{:?}",
            line(now_ms())
        );
        assert_eq!(
            line(expired).as_deref(),
            Some("Waiting messages: none (1 ran out of time and will not be sent).")
        );

        // A carrier writes it (the contact reads and refuses it): it may have
        // arrived once its time ran out. So may the new message that went
        // out behind it on the same link and waits since (T1 b).
        rig.set_mode(UP);
        rig.faults.refuse_messages.store(1, Ordering::SeqCst);
        let _ = rig.send("next").unwrap_err();
        assert!(alice_record(&rig, &row.message_id).is_some_and(|r| !r.unsent));
        assert_eq!(
            line(expired).as_deref(),
            Some("Waiting messages: none (2 were not confirmed in time and may have arrived).")
        );
        raven_core::horizon::set_lab_horizon_for_this_thread(None);
    }

    #[test]
    fn rlb1_probe_retries_only_while_the_peer_sheds_load() {
        let shed = "ipc LAN_DIAL: peer closed the connection during the handshake (3 attempts); \
                    the peer may be at its connection limit";
        // Overflow of a burst: shed twice, then through.
        let mut calls = 0;
        let mut slept = Vec::new();
        let got = retry_while_peer_sheds_load(
            5,
            Duration::from_millis(100),
            |d| slept.push(d),
            || {
                calls += 1;
                if calls < 3 {
                    Err(shed.to_string())
                } else {
                    Ok(calls)
                }
            },
        );
        assert_eq!(got, Ok(3));
        assert_eq!(slept.len(), 2);
        assert!(slept[0] >= Duration::from_millis(100) && slept[0] <= Duration::from_millis(150));
        assert!(slept[1] >= Duration::from_millis(200) && slept[1] <= Duration::from_millis(300));
        // A peer that keeps shedding is given up on after the last attempt, unchanged.
        let mut calls = 0;
        let err = retry_while_peer_sheds_load(
            3,
            Duration::ZERO,
            |_| {},
            || {
                calls += 1;
                Err::<(), _>(shed.to_string())
            },
        )
        .unwrap_err();
        assert_eq!((calls, err.as_str()), (3, shed));
        // Anything else (peer down, bad bundle) is not retried: one attempt.
        for other in [
            "ipc LAN_DIAL: lan connect: cannot connect (Connection refused)",
            "peer did not return an RLB1 bundle",
        ] {
            let mut calls = 0;
            let err = retry_while_peer_sheds_load(
                5,
                Duration::ZERO,
                |_| {},
                || {
                    calls += 1;
                    Err::<(), _>(other.to_string())
                },
            )
            .unwrap_err();
            assert_eq!((calls, err.as_str()), (1, other));
        }
    }

    /// Over Tor, a kept link may take the frames before the fresh link is
    /// shed at the handshake: the try is repeated, and the failure that ends
    /// the retries says the frames may have gone, whatever it says itself.
    #[test]
    fn a_shed_try_whose_frames_may_have_gone_is_told_when_the_retries_fail() {
        use raven_core::outbox::{frames_may_have_gone, FRAMES_MAY_HAVE_GONE};
        let shed = "ipc ONION_DIAL: peer closed the connection during the handshake (3 attempts); \
                    the peer may be at its connection limit";
        let shed_after_a_write = format!("{shed}{FRAMES_MAY_HAVE_GONE}");
        let plain = "ipc ONION_DIAL: onion connect: unreachable (no descriptor)";
        let run = |tries: Vec<Result<u32, String>>, attempts: u32| {
            let mut tries = tries.into_iter();
            let mut calls = 0;
            let got = retry_while_peer_sheds_load(
                attempts,
                Duration::ZERO,
                |_| {},
                || {
                    calls += 1;
                    tries.next().expect("no more tries")
                },
            );
            (calls, got)
        };
        // Shed after the kept link wrote, then a plain failure: told.
        let (calls, got) = run(vec![Err(shed_after_a_write.clone()), Err(plain.into())], 5);
        assert_eq!(calls, 2);
        assert_eq!(got, Err(format!("{plain}{FRAMES_MAY_HAVE_GONE}")));
        // The same, then shed plainly until the last attempt: told once.
        let (calls, got) = run(
            vec![
                Err(shed_after_a_write.clone()),
                Err(shed.into()),
                Err(shed.into()),
            ],
            3,
        );
        assert_eq!(calls, 3);
        assert_eq!(got, Err(format!("{shed}{FRAMES_MAY_HAVE_GONE}")));
        // A last failure that says so itself is not told twice.
        let (_, got) = run(
            vec![
                Err(shed_after_a_write.clone()),
                Err(shed_after_a_write.clone()),
            ],
            2,
        );
        assert_eq!(got, Err(shed_after_a_write.clone()));
        // An answer after it stands.
        let (calls, got) = run(vec![Err(shed_after_a_write), Ok(7)], 5);
        assert_eq!((calls, got), (2, Ok(7)));
        // Shed plainly, then a plain failure: nothing went, as before.
        let (calls, got) = run(vec![Err(shed.into()), Err(plain.into())], 5);
        assert_eq!(calls, 2);
        let err = got.unwrap_err();
        assert!(!frames_may_have_gone(&err), "{err}");
        assert_eq!(err, plain);
    }

    /// Keep watch's pause of the app: a send of the paused profile waits
    /// before its first store work, and is seen waiting; one of another
    /// profile goes on; the resume lets the waiting one go.
    #[test]
    fn a_send_waits_while_its_profile_is_paused() {
        let paused = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let peer = [7u8; 32];
        // Nothing paused: at once.
        wait_while_sends_paused(paused.path(), &peer);
        pause_sends(paused.path());
        pause_sends(paused.path());
        let started = Instant::now();
        wait_while_sends_paused(other.path(), &peer);
        assert!(started.elapsed() < Duration::from_secs(1));
        let dir = paused.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let send = std::thread::spawn(move || {
            wait_while_sends_paused(&dir, &peer);
            tx.send(()).unwrap();
        });
        let id = send.thread().id();
        let until = Instant::now() + Duration::from_secs(10);
        while !send_holds_nothing(id) {
            assert!(Instant::now() < until, "never seen waiting");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        assert!(!send_holds_nothing(std::thread::current().id()));
        resume_sends(other.path());
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        resume_sends(paused.path());
        rx.recv_timeout(Duration::from_secs(10))
            .expect("goes on at the resume");
        send.join().unwrap();
        assert!(!send_holds_nothing(id));
        // A send that looks at its friend holds nothing either, until its
        // look ends; a look no pause came into is not made again.
        let me = std::thread::current().id();
        let look = LookingAtFriend::start(paused.path());
        assert!(send_holds_nothing(me));
        assert!(!look.end(paused.path(), &peer), "no pause came");
        assert!(!send_holds_nothing(me));
        // A pause came into the look and ended within it: the look is made
        // again (what it saw may be from before a suspension).
        let look = LookingAtFriend::start(paused.path());
        pause_sends(paused.path());
        resume_sends(paused.path());
        assert!(look.end(paused.path(), &peer), "a pause came into the look");
        // A look made while its profile was paused: again too, after its
        // wait for the resume.
        pause_sends(paused.path());
        let look = LookingAtFriend::start(paused.path());
        let dir = paused.path().to_path_buf();
        // From before the resume's time begins, so a look that ends late (a
        // busy machine) reads no shorter than the pause was.
        let started = Instant::now();
        let resume = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            resume_sends(&dir);
        });
        assert!(look.end(paused.path(), &peer), "a look while paused");
        assert!(started.elapsed() >= Duration::from_millis(150));
        resume.join().unwrap();
        assert!(!send_holds_nothing(me));
        // A pause of another profile in this process is none of its own.
        let look = LookingAtFriend::start(paused.path());
        pause_sends(other.path());
        resume_sends(other.path());
        assert!(!look.end(paused.path(), &peer), "another profile's pause");
    }

    #[test]
    fn peer_send_lock_is_per_peer_and_times_out_with_a_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let (p1, p2) = ([1u8; 32], [2u8; 32]);
        let held = acquire_send_lock(dir.path(), &p1).unwrap();
        // Another peer is not held up.
        let other = acquire_send_lock_within(dir.path(), &p2, Duration::from_millis(50));
        assert!(other.is_ok());
        // The same peer waits, then gives up with an actionable message.
        let started = std::time::Instant::now();
        let err = match acquire_send_lock_within(dir.path(), &p1, Duration::from_millis(80)) {
            Ok(_) => panic!("lock must be held"),
            Err(e) => e,
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(err.starts_with("NOT SENT, nothing queued"), "{err}");
        assert!(err.contains("another `ash send` to this peer"), "{err}");
        assert!(err.contains("raven-node's outbox"), "{err}");
        drop(held);
        // raven-node's outbox takes the very same lock (shared core type).
        let worker = PeerSendLock::acquire_within(dir.path(), &p1, Duration::ZERO).unwrap();
        assert!(acquire_send_lock_within(dir.path(), &p1, Duration::from_millis(80)).is_err());
        drop(worker);
        assert!(acquire_send_lock_within(dir.path(), &p1, Duration::from_millis(80)).is_ok());
        // The lock file is the inert `*.lock.sqlite` shape (first-install safe).
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(
            names
                .iter()
                .all(|n| n.starts_with(".send_") && n.contains(".lock.sqlite")),
            "{names:?}"
        );
    }

    /// K: a send that finds the per-peer lock taken (raven-node's outbox doing
    /// its store work, or another terminal) says so in one line and waits a
    /// bounded time; a free lock prints nothing.
    #[test]
    fn a_send_behind_a_held_lock_says_it_is_waiting_and_stays_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let peer = [7u8; 32];
        let mut lines = Vec::new();
        let free = acquire_send_lock_noting_within(
            dir.path(),
            &peer,
            "Bob",
            Duration::from_secs(1),
            &mut |l| lines.push(l.to_string()),
        );
        assert!(free.is_ok() && lines.is_empty(), "{lines:?}");
        drop(free);

        // Held briefly (the worker's store-only section): wait, then go on.
        // The holder's time (longer than one turn of the wait) begins once the
        // send has said that it waits, however late it came to the lock.
        let mut held =
            Some(PeerSendLock::acquire_within(dir.path(), &peer, Duration::ZERO).unwrap());
        let mut releaser = None;
        let got = acquire_send_lock_noting_within(
            dir.path(),
            &peer,
            "Bob",
            Duration::from_secs(5),
            &mut |l| {
                lines.push(l.to_string());
                releaser = held.take().map(|held| {
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(300));
                        drop(held);
                    })
                });
            },
        );
        releaser
            .expect("the send met the held lock")
            .join()
            .unwrap();
        assert!(got.is_ok());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("waiting: another send to Bob"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("raven-node"), "{}", lines[0]);
        assert!(lines[0].contains("at most 5s"), "{}", lines[0]);
        drop(got);

        // Held throughout: the wait ends at its bound with the refusal.
        let _held = PeerSendLock::acquire_within(dir.path(), &peer, Duration::ZERO).unwrap();
        lines.clear();
        let started = std::time::Instant::now();
        let err = match acquire_send_lock_noting_within(
            dir.path(),
            &peer,
            "Bob",
            Duration::from_millis(150),
            &mut |l| lines.push(l.to_string()),
        ) {
            Ok(_) => panic!("lock must be held"),
            Err(e) => e,
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(lines.len(), 1);
        assert!(err.starts_with("NOT SENT, nothing queued"), "{err}");
        // The production bound is stated in the line and is short: no send
        // holds the lock across its message dial any more (T13 b).
        assert!(send_lock_waiting_text("Bob", PEER_SEND_LOCK_WAIT).contains("at most 30s"));
    }

    /// T13 (d): a send that gave up waiting for the friend's send lock is
    /// another send in progress ("wait a moment"), never "Raven couldn't
    /// send this message" (the engine showed Failed).
    #[test]
    fn a_send_lock_timeout_is_a_send_in_progress() {
        use super::super::ext::{classify_cause, Cause};
        let dir = tempfile::tempdir().unwrap();
        let peer = [9u8; 32];
        let _held = PeerSendLock::acquire_within(dir.path(), &peer, Duration::ZERO).unwrap();
        let err = match acquire_send_lock_within(dir.path(), &peer, Duration::from_millis(50)) {
            Ok(_) => panic!("lock must be held"),
            Err(e) => e,
        };
        assert_eq!(classify_cause(&err), Cause::SendInProgress, "{err}");
    }

    #[test]
    fn send_failure_line_distinguishes_queued_unconfirmed_and_refused() {
        let ctx = SendCtx {
            name: "Bob".into(),
            ..SendCtx::default()
        };
        let day = RetryNote {
            expires_at_ms: now_ms() + raven_core::ENVELOPE_VALIDITY_MS,
            copy_expires_at_ms: 0,
            background: false,
            custodians: Vec::new(),
            carry_first: None,
        };
        let queued = queued_text(&ctx, "ipc: timed out; mid=07070707…", "", &day);
        assert_eq!(
            send_failure_line(&queued),
            queued,
            "queued is not a refusal"
        );
        let unconfirmed = unconfirmed_text(
            &ctx,
            "WAITING_FOR_ENDPOINT_ACK: no sealed ACK came back; mid=07070707…",
            "",
            &day,
        );
        assert_eq!(send_failure_line(&unconfirmed), unconfirmed);
        assert!(!unconfirmed.contains("send refused"), "{unconfirmed}");
        // Text no sentence covers keeps the old refusal form, untouched inside...
        assert_eq!(
            send_failure_line("ATSAM_SESSION_REQUIRED: not the one bound"),
            "send refused: ATSAM_SESSION_REQUIRED: not the one bound"
        );
        // ...a raw daemon error becomes a NOT SENT sentence.
        let raw = send_failure_line(
            "ipc LAN_DIAL: lan connect: cannot connect to 127.0.0.1:9 (127.0.0.1:9: Connection \
             refused (os error 61))",
        );
        assert!(raw.starts_with("NOT SENT: "), "{raw}");
        assert!(raw.contains("Connection refused"), "{raw}");
        assert_eq!(
            not_sent_nothing_queued(&ctx, "NOT SENT: earlier message"),
            "NOT SENT: earlier message"
        );
        let plain = not_sent_nothing_queued(&ctx, "bad payload");
        assert!(plain.starts_with("NOT SENT: "), "{plain}");
        assert!(plain.contains("(technical: bad payload)"), "{plain}");
    }

    // ── The long message horizon (Phase 5a, P5.8) ──────────────────────────

    /// This thread's horizon lab switch, set back when the test ends.
    struct HorizonOn;

    impl HorizonOn {
        fn set(on: bool) -> Self {
            raven_core::horizon::set_lab_horizon_for_this_thread(Some(on));
            Self
        }
    }

    impl Drop for HorizonOn {
        fn drop(&mut self) {
            raven_core::horizon::set_lab_horizon_for_this_thread(None);
        }
    }

    impl Rig {
        fn alice_parked(&self) -> Vec<raven_core::indexed_session_store::ParkedOutbound> {
            IndexedSessionStore::open(self.a.path())
                .unwrap()
                .parked_for_recipient(&self.bob.public_key_bytes())
                .unwrap()
        }

        /// Bob's inbox in the order the messages arrived.
        fn bob_inbox_in_order(&self) -> Vec<String> {
            let mut store = IndexedSessionStore::open(self.b.path()).unwrap();
            let mut rows = store.list_endpoint_inbox().unwrap();
            rows.sort_by_key(|row| row.received_at_ms);
            rows.into_iter()
                .map(|row| String::from_utf8_lossy(&row.plaintext).into_owned())
                .collect()
        }

        /// A message to Bob parked as a send without a session parks it
        /// (staged with the sentinel binding, no sealed copy).
        fn park_directly(&self, text: &str) -> [u8; 16] {
            use rand::RngCore;
            let bob = self.bob.public_key_bytes();
            let mut mid = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut mid);
            let now = now_ms();
            let zero = raven_core::horizon::SENTINEL_BINDING;
            raven_core::ensure_outbound_queued_history(
                self.a.path(),
                &bob,
                &zero,
                &zero,
                &mid,
                now,
                Some(text),
            )
            .unwrap();
            let deadline = raven_core::horizon::message_deadline(now);
            assert!(IndexedSessionStore::open(self.a.path())
                .unwrap()
                .park_outbound(&bob, &mid, None, now, deadline, now)
                .unwrap());
            mid
        }
    }

    /// With the horizon on, a send to a contact that is unreachable and has
    /// no session is parked until its deadline instead of NOT SENT: the
    /// body staged with the zero sentinel binding, history `queued`, a route
    /// record that says it never left this computer, and the queued line in
    /// the parked words. When the contact is back, the next send sets up a
    /// session and delivers it first, then its own message.
    #[test]
    fn send_to_offline_contact_without_session_parks_when_gate_on() {
        let _horizon = HorizonOn::set(true);
        let rig = Rig::new(0xC1);
        rig.set_mode(DOWN);
        let before = now_ms();
        let err = rig.send("while you were away").unwrap_err();
        assert!(err.starts_with(super::super::ext::QUEUED_PREFIX), "{err}");
        assert!(
            err.contains(
                "is queued: Peer isn't reachable now. When you are both on the same network, \
                 RAVEN first sets up a new secure connection, then sends it. It can wait until"
            ),
            "{err}"
        );
        assert!(err.contains("\"while you were away\""), "{err}");
        assert!(err.contains("HORIZON_PARKED"), "{err}");
        assert!(!err.contains("NOT SENT"), "{err}");
        // Not "it is gone" in the chat either.
        assert_eq!(send_failure_line(&err), err);
        assert_eq!(rig.alice_sessions(), 0, "nothing was paired");
        let parked = rig.alice_parked();
        assert_eq!(parked.len(), 1);
        let row = &parked[0];
        assert_eq!(row.from_session, None);
        assert!(row.created_at_ms >= before);
        assert_eq!(
            row.deadline_ms,
            raven_core::horizon::message_deadline(row.created_at_ms)
        );
        let staged = raven_core::load_staged_outbound_body(rig.a.path(), &row.message_id)
            .unwrap()
            .expect("the body is staged");
        assert!(raven_core::horizon::is_sentinel_stage(&staged));
        assert_eq!(staged.body, "while you were away");
        assert_eq!(
            rig.alice_history(),
            vec![("while you were away".to_string(), "queued".to_string())]
        );
        let record = alice_record(&rig, &row.message_id).expect("route record");
        assert!(record.unsent, "it never left this computer");
        // The crash repair of the stage keeps it waiting.
        raven_core::reconcile_outbound_stage_history(rig.a.path()).unwrap();
        assert_eq!(rig.alice_history()[0].1, "queued");

        rig.set_mode(UP);
        rig.send("back again").unwrap();
        assert!(rig.alice_parked().is_empty());
        assert_eq!(
            rig.bob_inbox_in_order(),
            vec!["while you were away", "back again"]
        );
        assert!(
            rig.alice_history().iter().all(|(_, d)| d == "delivered"),
            "{:?}",
            rig.alice_history()
        );
        assert!(
            raven_core::load_staged_outbound_body(rig.a.path(), &row.message_id)
                .unwrap()
                .is_none()
        );
    }

    /// The gate off: the same send says NOT SENT as before and parks nothing.
    #[test]
    fn send_to_offline_contact_without_session_is_not_sent_when_gate_off() {
        let _horizon = HorizonOn::set(false);
        let rig = Rig::new(0xC3);
        rig.set_mode(DOWN);
        let err = rig.send("anyone").unwrap_err();
        assert!(err.starts_with("NOT SENT: "), "{err}");
        assert!(err.contains("It was not kept: a first message"), "{err}");
        assert!(rig.alice_parked().is_empty());
        assert!(rig.alice_history().is_empty());
        assert!(raven_core::list_staged_outbound_bodies(rig.a.path())
            .unwrap()
            .is_empty());
    }

    /// Parked messages count toward MAX_QUEUED_PER_PEER, on the parking
    /// path (no session) and on the queueing one (a session).
    #[test]
    fn parked_rows_count_toward_max_queued_per_peer() {
        let _horizon = HorizonOn::set(true);
        let rig = Rig::new(0xC5);
        rig.set_mode(DOWN);
        for i in 0..MAX_QUEUED_PER_PEER {
            rig.park_directly(&format!("parked {i}"));
        }
        let err = rig.send("one too many").unwrap_err();
        assert!(
            err.starts_with("NOT SENT: 32 earlier messages to Peer are already waiting"),
            "{err}"
        );
        assert_eq!(rig.alice_parked().len(), MAX_QUEUED_PER_PEER);
        assert!(rig
            .alice_history()
            .iter()
            .all(|(body, _)| body != "one too many"));
        let store = IndexedSessionStore::open(rig.a.path()).unwrap();
        assert_eq!(
            waiting_for_peer(rig.a.path(), &store, &rig.bob.public_key_bytes()).unwrap(),
            MAX_QUEUED_PER_PEER
        );
    }

    /// Before a new message is sealed into a session, the contact's parked
    /// messages are sealed into it first, under the same send lock: offline,
    /// they queue ahead of it (lower ratchet indices); back online, all are
    /// delivered in send order.
    #[test]
    fn parked_rows_resealed_before_new_message_in_same_send() {
        let _horizon = HorizonOn::set(true);
        let rig = Rig::new(0xC7);
        rig.send("hello").unwrap();
        let first = rig.park_directly("parked first");
        let second = rig.park_directly("parked second");
        rig.set_mode(DOWN);
        let err = rig.send("new one").unwrap_err();
        assert!(err.starts_with(super::super::ext::QUEUED_PREFIX), "{err}");
        assert!(rig.alice_parked().is_empty(), "sealed again");
        let mut waiting = rig.alice_waiting();
        waiting.sort_by_key(|row| row.ratchet_index);
        let order: Vec<[u8; 16]> = waiting.iter().map(|row| row.message_id).collect();
        assert_eq!(order.len(), 3);
        assert_eq!(&order[..2], &[first, second], "parked ones first");
        // Their stages follow the new copies.
        for row in &waiting[..2] {
            let staged = raven_core::load_staged_outbound_body(rig.a.path(), &row.message_id)
                .unwrap()
                .unwrap();
            assert!(!raven_core::horizon::is_sentinel_stage(&staged));
            assert_eq!(staged.session_id_hex, hex::encode(row.session_id));
        }
        rig.set_mode(UP);
        rig.send("and now").unwrap();
        assert_eq!(
            rig.bob_inbox_in_order(),
            vec![
                "hello",
                "parked first",
                "parked second",
                "new one",
                "and now"
            ]
        );
    }

    /// Review 5a-1: `raven outbox cancel` of a message parked before any
    /// session existed. It was listed as waiting, yet the cancel said it was
    /// not waiting, and it was delivered once Bob was back. Now it is given
    /// up (history `cancelled`, its stage and route record gone), a second
    /// cancel says it is not waiting, and nothing of it reaches Bob.
    #[test]
    fn cancel_stops_a_message_parked_without_a_session() {
        let _horizon = HorizonOn::set(true);
        let rig = Rig::new(0xCB);
        rig.set_mode(DOWN);
        let err = rig.send("never mind").unwrap_err();
        assert!(err.contains("HORIZON_PARKED"), "{err}");
        let mid = rig.alice_parked()[0].message_id;
        assert!(alice_record(&rig, &mid).is_some());
        super::super::ext::cancel_outbound(rig.a.path(), &mid, true).unwrap();
        assert!(rig.alice_parked().is_empty());
        assert!(raven_core::load_staged_outbound_body(rig.a.path(), &mid)
            .unwrap()
            .is_none());
        assert!(alice_record(&rig, &mid).is_none());
        assert_eq!(
            rig.alice_history(),
            vec![("never mind".to_string(), "cancelled".to_string())]
        );
        let again = super::super::ext::cancel_outbound(rig.a.path(), &mid, true).unwrap_err();
        assert!(again.contains("is not waiting to be delivered"), "{again}");
        rig.set_mode(UP);
        rig.send("hello again").unwrap();
        assert_eq!(rig.bob_inbox_in_order(), vec!["hello again"]);
        assert!(rig
            .alice_history()
            .contains(&("never mind".to_string(), "cancelled".to_string())));
    }

    /// Review 5a-1: the same for a message parked from its session (its
    /// envelope ran out while Bob was away): it has no outbox row any more,
    /// and is cancelled all the same.
    #[test]
    fn cancel_stops_a_message_parked_from_its_session() {
        let _horizon = HorizonOn::set(true);
        let rig = Rig::new(0xCD);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        rig.send("parked from the session").unwrap_err();
        let row = rig.alice_waiting().remove(0);
        let bob = rig.bob.public_key_bytes();
        let mut store = IndexedSessionStore::open(rig.a.path()).unwrap();
        let key = store
            .record_key_for_session_id(&row.session_id)
            .unwrap()
            .unwrap();
        let parked = raven_core::outbox::park_or_give_up_expired(
            rig.a.path(),
            &mut store,
            &key,
            &bob,
            &row.session_id,
            &row.object_digest,
            &row.message_id,
            false,
            now_ms(),
        )
        .unwrap();
        assert!(
            matches!(parked, raven_core::outbox::ExpiredMessage::Parked { .. }),
            "{parked:?}"
        );
        drop(store);
        assert!(rig.alice_waiting().is_empty());
        assert_eq!(rig.alice_parked()[0].from_session, Some(row.session_id));
        super::super::ext::cancel_outbound(rig.a.path(), &row.message_id, true).unwrap();
        assert!(rig.alice_parked().is_empty());
        assert!(
            raven_core::load_staged_outbound_body(rig.a.path(), &row.message_id)
                .unwrap()
                .is_none()
        );
        assert!(rig.alice_history().contains(&(
            "parked from the session".to_string(),
            "cancelled".to_string()
        )));
        rig.set_mode(UP);
        rig.send("after").unwrap();
        assert_eq!(rig.bob_inbox_in_order(), vec!["hello", "after"]);
    }

    /// The letter gate open for this thread (Phase 5b): the custody gate,
    /// the horizon and the letters.
    struct LettersOn;

    impl LettersOn {
        fn set() -> Self {
            use raven_core::custody_gate::{set_custody_gates_for_this_thread, CustodyGates};
            set_custody_gates_for_this_thread(Some(CustodyGates {
                live: true,
                wan: false,
            }));
            raven_core::horizon::set_lab_horizon_for_this_thread(Some(true));
            raven_core::horizon::set_lab_letter_for_this_thread(Some(true));
            Self
        }
    }

    impl Drop for LettersOn {
        fn drop(&mut self) {
            raven_core::horizon::set_lab_letter_for_this_thread(None);
            raven_core::horizon::set_lab_horizon_for_this_thread(None);
            raven_core::custody_gate::set_custody_gates_for_this_thread(None);
        }
    }

    /// Re-verify of review 5a-1/cross-4: `raven outbox cancel` of a message
    /// the worker had already moved into a sealed letter together with
    /// another one. Only its outbox copy was given up: the letter book kept
    /// the letter as it was, the worker still offered it to friends, and Bob
    /// could collect the cancelled message from it. Now that letter is
    /// marked to be withdrawn (never offered again), and the worker's
    /// re-letter seals what else it carried into a new letter without the
    /// cancelled message.
    #[test]
    fn cancel_takes_the_message_out_of_its_letter() {
        use raven_core::horizon::letters::{build_letters, has_unlettered, reletter, DirectCopy};
        use raven_core::letter_deposits;
        let _letters = LettersOn::set();
        let rig = Rig::new(0xCF);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        rig.send("keep me").unwrap_err();
        rig.send("cancel me").unwrap_err();
        let mut waiting = rig.alice_waiting();
        waiting.sort_by_key(|row| row.ratchet_index);
        assert_eq!(waiting.len(), 2);
        let (keep, cancel) = (waiting[0].message_id, waiting[1].message_id);
        let direct: Vec<DirectCopy> = waiting
            .iter()
            .map(|row| DirectCopy {
                message_id: row.message_id,
                session_id: row.session_id,
            })
            .collect();
        let a = rig.a.path();
        let bob = rig.bob.public_key_bytes();
        let mut store = IndexedSessionStore::open(a).unwrap();
        let build = build_letters(a, &rig.alice, &mut store, &bob, &direct, now_ms()).unwrap();
        assert_eq!(build.held, None);
        assert_eq!(build.letters.len(), 1);
        assert_eq!(build.letters[0].message_ids, vec![keep, cancel]);
        drop(store);
        super::super::ext::cancel_outbound(a, &cancel, true).unwrap();
        assert!(rig
            .alice_history()
            .contains(&("cancel me".to_string(), "cancelled".to_string())));
        let book = letter_deposits::load(a, now_ms()).unwrap();
        assert!(
            book.carrying(&bob, &cancel).is_empty(),
            "no letter that may still be offered carries the cancelled message"
        );
        assert!(book
            .letters
            .iter()
            .all(|row| row.withdraw || !row.message_ids.contains(&cancel)));
        // The worker's letter step letters what the withdrawn letter carried
        // besides (review letters-3's re-letter): `keep` only.
        let mut store = IndexedSessionStore::open(a).unwrap();
        assert!(has_unlettered(a, &mut store, &bob, now_ms()));
        let rows = reletter(a, &rig.alice, &mut store, &bob, now_ms()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].message_ids, vec![keep]);
        let book = letter_deposits::load(a, now_ms()).unwrap();
        assert_eq!(book.carrying(&bob, &keep).len(), 1);
        assert!(book.carrying(&bob, &cancel).is_empty());
    }

    /// The cancel answer says when Bob may have the message anyway: a
    /// letter already with a friend (it may be collected before its
    /// withdraw arrives), a book that could not be read, or a copy a carrier
    /// already wrote. The TUI reads `may have it anyway`.
    #[test]
    fn the_cancel_answer_names_a_letter_already_with_a_friend() {
        use raven_core::letter_deposits::CancelledLetters;
        let note = super::super::ext::cancelled_note;
        let held = Ok(CancelledLetters {
            withdrawn: 1,
            with_friend: true,
        });
        let line = note("Bob", false, &held);
        assert!(line.contains("already with a friend"), "{line}");
        assert!(line.contains("may have it anyway"), "{line}");
        let unreadable = note("Bob", false, &Err("letter_deposits.json: locked".into()));
        assert!(unreadable.contains("may have it anyway"));
        let placed_nowhere = Ok(CancelledLetters {
            withdrawn: 1,
            with_friend: false,
        });
        assert_eq!(note("Bob", false, &placed_nowhere), "");
        assert!(note("Bob", true, &placed_nowhere).contains("already sent once"));
    }

    /// RetryNote shows the message's deadline (written + 7 d) while the
    /// horizon is on; the envelope's expiry while it is off.
    #[test]
    fn retry_note_shows_the_deadline() {
        let rig = Rig::new(0xC9);
        rig.send("hello").unwrap();
        rig.set_mode(DOWN);
        let _horizon = HorizonOn::set(false);
        rig.send("queued").unwrap_err();
        let row = rig.alice_waiting().remove(0);
        let expiry = envelope_expiry(&row.immutable_envelope_bytes);
        let staged = raven_core::load_staged_outbound_body(rig.a.path(), &row.message_id)
            .unwrap()
            .unwrap();
        let routes = [DialRoute {
            carrier: DialCarrier::Lan,
            dial: "127.0.0.1:9".into(),
        }];
        let handoff = OutboxHandoff::new(rig.a.path(), &routes, rig.bob.public_key_bytes(), None);
        assert_eq!(handoff.note(&row.message_id, expiry).expires_at_ms, expiry);
        let _horizon = HorizonOn::set(true);
        let deadline = raven_core::horizon::message_deadline(staged.created_at_ms);
        assert!(deadline > expiry);
        assert_eq!(
            handoff.note(&row.message_id, expiry).expires_at_ms,
            deadline
        );
        assert_eq!(
            handoff.note_own(&row.message_id, expiry).expires_at_ms,
            deadline
        );
        // No staged body: the envelope's expiry.
        assert_eq!(handoff.note(&[0x77; 16], expiry).expires_at_ms, expiry);
        // The queued line names it: "(in 6 days)" or "(in 7 days)", never 24 h.
        let err = rig.send("queued too").unwrap_err();
        assert!(err.starts_with(super::super::ext::QUEUED_PREFIX), "{err}");
        assert!(!err.contains("(in about 24 h)"), "{err}");
    }
}

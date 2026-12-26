//! Messages: `messages.*`, the send worker, honest delivery states and the
//! events they cause.
//!
//! Where each message stands comes from three sources, strongest first (the
//! terminal app's `tui/delivery.rs` `tick`, branch feature/terminal-app):
//! the chat history (raven-core marks a row `delivered` only after the
//! friend's signed receipt was verified), raven-node's outbox (`queued`,
//! `sent`, `held`) and this session's own send jobs. "sent" means handed to
//! the friend's computer and not confirmed; "delivered" appears only after a
//! signed receipt, and the `receipt` event always comes first.
//!
//! A message sent in this session has an id of its own (`pending-N`) from
//! the start; once the history shows its row, the row is bound to it and
//! keeps that id for the rest of the session.
//!
//! What is unread is the terminal app's own count, from the read markers
//! both apps share (ash's tui/read_marks.rs): the friend's messages after
//! the one last read on this computer, in either app. `messages.mark_read`
//! moves a marker (never back), and an `unread` event follows every change
//! of a count, the terminal app's reads among them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ash_engine::engine::{self as bridge, Carrier, ContactView, ReadMark, ReadMarks};
use raven_core::chat_history::ChatHistoryEntry;
use raven_core::ipc::OutboxItem;
use serde_json::{json, Map, Value};

use crate::engine::{lock, now_ms, Inner, OutboxSnap};
use crate::envelope::{code, ApiError, Args, OpResult};
use crate::explain::{self, OutcomeKind};
use crate::safety;
use crate::settings::Delivery;

/// How long a friend counts as in touch after a message arrived from them or
/// one of theirs was delivered (the terminal app's presence.rs).
const IN_TOUCH_FOR: Duration = Duration::from_secs(15 * 60);
/// Messages one `messages.history` returns at most.
const HISTORY_MAX: u64 = 1000;
const HISTORY_DEFAULT: u64 = 100;

/// API.md's `Message.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Sending,
    Sent,
    Delivered,
    Waiting,
    TimeRanOut,
    NotSentMeetFirst,
    Failed,
}

impl State {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            State::Sending => "sending",
            State::Sent => "sent",
            State::Delivered => "delivered",
            State::Waiting => "waiting",
            State::TimeRanOut => "time_ran_out",
            State::NotSentMeetFirst => "not_sent_meet_first",
            State::Failed => "failed",
        }
    }
}

/// Where a send job is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Job {
    Queued,
    Running,
    Done,
}

/// How a send job ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The friend's signed receipt came back, over `path`.
    Delivered { path: PathLabel },
    /// Queued on this computer. `background`: raven-node keeps trying it.
    /// `connect`: the dial never reached the friend's Raven.
    Waiting { background: bool, connect: bool },
    /// Written to the friend's computer, not confirmed.
    Sent,
    /// Nothing was queued. `meet_first`: no secure connection with the
    /// friend, and their computer couldn't be reached to set one up.
    NotSent { meet_first: bool },
    /// The background program could not be started or reached: nothing was
    /// dialled or written.
    NodeUnavailable,
    /// Stopped before it ran.
    Stopped,
    /// Held back, nothing dialled or written: the app's own node is paused
    /// (the iPhone app in the background) or Lock v2 holds the profile
    /// ([`explain::held_back`]). Never kept as a send's outcome: the job
    /// goes back to the queue (it reads Sending) and runs again after
    /// `node.resume` or the unlock ([`Inner::release_held_sends`]).
    HeldBack,
}

impl Outcome {
    /// The send queued nothing and wrote no history row: no row is its own.
    fn wrote_nothing(&self) -> bool {
        matches!(
            self,
            Outcome::NotSent { .. } | Outcome::NodeUnavailable | Outcome::Stopped
        )
    }

    /// Nothing of the message can have reached the friend's computer.
    fn never_written(&self) -> bool {
        matches!(
            self,
            Outcome::NotSent { .. }
                | Outcome::NodeUnavailable
                | Outcome::Stopped
                | Outcome::Waiting { connect: true, .. }
        )
    }
}

/// raven-node's outbox says the message was written, or may have been since
/// its send answered, whatever its state: listed as `sent`, or as one that
/// may have left this computer (`may_have_left`: a later attempt broke once
/// its frames began to go out, or a friend holds a copy).
fn written_since(outbox: Option<&OutboxItem>) -> bool {
    outbox.is_some_and(|item| item.state == "sent" || item.may_have_left)
}

/// Whether a message of yours that a stop ends may already be on the
/// friend's computer: raven-node's outbox says it was written, or may have
/// been ([`written_since`]); else its send in this session got as far as
/// the friend's Raven, or may have, whatever the outbox lists yet; else,
/// for one this session did not send, raven-node tried it, or its history
/// says it was sent.
fn stop_may_have_arrived(
    outbox: Option<&OutboxItem>,
    state: State,
    outcome: Option<&Outcome>,
) -> bool {
    written_since(outbox)
        || match outcome {
            Some(outcome) => !outcome.never_written(),
            None => match outbox {
                Some(item) => item.attempts > 0,
                None => state == State::Sent,
            },
        }
}

/// Whether the same text sent again as a new message may show twice: the
/// first may be on the friend's computer, unless its send in this session
/// reached nothing of theirs and raven-node's outbox has not written it, or
/// may have, since ([`written_since`]).
fn may_arrive_twice(outbox: Option<&OutboxItem>, outcome: Option<&Outcome>) -> bool {
    written_since(outbox) || !outcome.is_some_and(Outcome::never_written)
}

/// One message sent in this session.
#[derive(Debug, Clone)]
pub(crate) struct Pending {
    pub id: String,
    /// The friend's key in lower case.
    pub peer: String,
    pub address: String,
    pub body: String,
    pub created_ms: u64,
    pub started: Instant,
    /// The ids of the friend's rows of yours when it was sent: none of them
    /// is its row.
    pub snapshot: HashSet<String>,
    pub bound_mid: Option<String>,
    pub job: Job,
    pub outcome: Option<Outcome>,
    /// The send's own text (the CLI's outcome sentence), for Details.
    pub raw: String,
    /// How it travelled, once raven-node's outbox delivered it (its last
    /// path to the friend then): kept, so a later delivery to the same
    /// friend does not change it.
    pub path: Option<PathLabel>,
    /// The friend that held a sealed copy of it (their key, and their name
    /// here), kept with `path` for this run: the receipt that follows says
    /// "via" them.
    pub via: Option<Holder>,
    pub finished: Option<Instant>,
    /// The history row that keeps it as not sent while it waits unsent
    /// (held by a pause or Lock v2, or unfinished when the node paused):
    /// written so that it is not lost when the app ends meanwhile (iOS ends
    /// a suspended app at will), and left out of the chats while this send
    /// runs ([`Inner::keep_until_sent`]).
    pub kept: Option<String>,
    /// The id that row had before it took the message's own
    /// ([`Inner::own_row_named`]): a history read before the change still
    /// holds a row under it, which is left out of the chats too.
    pub kept_before: Option<String>,
    /// The CLI named the send's own row in this try with no row keeping
    /// the send ([`Inner::own_row_named`]): it writes that row now, so no
    /// keeping row is written beside it until the try ends (one written
    /// then would show as Not sent beside the message if the app ended
    /// before the send did).
    pub told: bool,
    /// A photo's send (`attachments.send`): what its attachment's stored
    /// form says. `body` is that stored form, which has no key: the offer
    /// that travels is made again from the attachment's row when the
    /// send's turn comes (attachments.rs).
    pub attachment: Option<Arc<crate::attachments::Meta>>,
}

impl Pending {
    /// Waits unsent with nothing on disk for it: not ended, not kept, no
    /// row of its own, and not writing its own row now ([`Pending::told`]).
    fn unkept(&self) -> bool {
        self.job != Job::Done && self.kept.is_none() && self.bound_mid.is_none() && !self.told
    }
}

/// What the last observation saw, to tell what changed.
#[derive(Debug, Default)]
struct Observed {
    /// Each message's state, attempts and deadline (`until_ms`).
    states: HashMap<String, (State, u32, Option<u64>)>,
    incoming: HashSet<String>,
    presence: HashMap<String, &'static str>,
    receipts: HashSet<String>,
    /// Each message's friend that holds a copy (`via_name`, `via_friend`),
    /// as last told.
    holders: HashMap<String, (String, bool)>,
    /// Each friend's unread count, by key.
    unread: HashMap<String, usize>,
}

#[derive(Debug, Default)]
pub(crate) struct MessageBook {
    next: u64,
    pub(crate) pendings: Vec<Pending>,
    /// Rows of yours written for nothing (a keeping row its send no longer
    /// needs) that could not go at once (the history's lock was held, or
    /// Keep watch's pause's budget had ended): (friend, row id), taken out
    /// at a send's end and at the watcher's beat ([`Inner::drop_orphans`]).
    pub(crate) orphans: Vec<(String, String)>,
    /// The ids of every such row of this run, lower case, whether it went
    /// yet or not (a row id is never used again): no send takes one for
    /// its own and no chat shows one ([`kept_rows`]).
    pub(crate) gone: HashSet<String>,
    /// History row id → the session id it is shown under.
    alias: HashMap<String, String>,
    observed: Option<Observed>,
    /// When each friend was last in touch (this session): (when, wall ms).
    touches: HashMap<String, (Instant, u64)>,
    /// Ended messages Send again replaced with a new one (`messages.retry`'s
    /// `replaces`): `messages.history` leaves them out, so a chat shows one
    /// bubble for the text, the new one.
    replaced: HashSet<String>,
    /// Messages of yours another program on this profile sent (the terminal
    /// app, the CLI) after this engine's first look, by id.
    foreign: HashSet<String>,
    /// The path each of those was delivered on, read once (None: looked,
    /// none found).
    foreign_paths: HashMap<String, Option<PathLabel>>,
    /// Ended messages the person deleted (`messages.delete`) or replaced
    /// with Send again, read from `desktop_hidden.json` on first use: the
    /// chats leave them out.
    hidden: Option<HashSet<String>>,
    /// How each delivered message of yours travelled and when its receipt
    /// came, by history id, as `desktop_private.rms` keeps them (read on
    /// first use; settings.rs).
    deliveries: Option<Deliveries>,
    /// Where this run's sends last delivered to each friend on the local
    /// network (the address, when), by key in lower case: Routes shows the
    /// address in use (E1).
    pub(crate) lan_used: HashMap<String, (String, u64)>,
    /// What the last look saw of the attachments the rows carry, and what
    /// the apps were told of them (attachments.rs).
    pub(crate) att: crate::attachments::AttBook,
}

/// [`MessageBook::deliveries`]: the records, whether the file could be
/// read (one that can't is never written over), and whether a record
/// changed since the last save.
#[derive(Debug, Default)]
struct Deliveries {
    records: HashMap<String, Delivery>,
    readable: bool,
    changed: bool,
}

/// One message as the app sees it.
#[derive(Debug, Clone)]
pub(crate) struct View {
    pub id: String,
    /// Its history row id, once it has one.
    pub mid: Option<String>,
    pub peer: String,
    pub address: String,
    pub incoming: bool,
    pub text: String,
    pub at_ms: u64,
    pub state: State,
    pub until_ms: Option<u64>,
    pub path: Option<PathLabel>,
    /// A message of yours a friend holds (path `friend` or `handoff`): that
    /// friend's name on this computer (API.md's `via_name`).
    pub via_name: Option<String>,
    /// With `via_name`: whether that friend is one you verified and have
    /// not blocked, as they are now (API.md's `via_friend`).
    pub via_friend: bool,
    /// When the engine saw its receipt (yours, delivered), when it did.
    pub delivered_at_ms: Option<u64>,
    pub attempts: Option<u32>,
    pub history: Option<String>,
    pub outbox: Option<OutboxItem>,
    pub pending: Option<Pending>,
    /// The photo (later: voice message, file) the message carries: API.md's
    /// `attachment`. `text` is its caption then, never its stored form
    /// ([`Inner::attach`], attachments.rs).
    pub attachment: Option<crate::attachments::AttView>,
}

impl View {
    /// What its send in this session answered, once it did.
    fn outcome(&self) -> Option<&Outcome> {
        self.pending.as_ref().and_then(|p| p.outcome.as_ref())
    }

    /// Whether a stop says it may already be on the friend's computer
    /// ([`stop_may_have_arrived`]).
    fn stop_may_have_arrived(&self) -> bool {
        stop_may_have_arrived(self.outbox.as_ref(), self.state, self.outcome())
    }

    /// Whether the same text sent again may show twice
    /// ([`may_arrive_twice`]).
    fn may_arrive_twice(&self) -> bool {
        may_arrive_twice(self.outbox.as_ref(), self.outcome())
    }

    /// When its receipt came, when that was noticeably later than it was
    /// written (`bridge::LATE_DELIVERY_MS`): the apps then say when (E1: a
    /// message that waited an hour said only "Delivered").
    pub(crate) fn late_delivery(&self) -> Option<u64> {
        self.delivered_at_ms
            .filter(|at| *at >= self.at_ms.saturating_add(bridge::LATE_DELIVERY_MS))
    }

    pub(crate) fn json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), self.id.clone().into());
        m.insert("address".into(), self.address.clone().into());
        m.insert(
            "direction".into(),
            if self.incoming { "in" } else { "out" }.into(),
        );
        m.insert("text".into(), safety::text(&self.text).into());
        m.insert("at_ms".into(), self.at_ms.into());
        m.insert("state".into(), self.state.as_str().into());
        if let Some(until) = self.until_ms {
            m.insert("until_ms".into(), until.into());
        }
        if let Some(path) = &self.path {
            m.insert("path".into(), path.text.clone().into());
            m.insert("path_kind".into(), path.kind.into());
        }
        if let Some(via) = &self.via_name {
            m.insert("via_name".into(), via.clone().into());
            m.insert("via_friend".into(), self.via_friend.into());
        }
        if let Some(at) = self.late_delivery() {
            m.insert("delivered_at_ms".into(), at.into());
        }
        if let Some(attempts) = self.attempts {
            m.insert("attempts".into(), attempts.into());
        }
        if let Some(attachment) = &self.attachment {
            m.insert("attachment".into(), attachment.json());
        }
        Value::Object(m)
    }
}

/// A friend's mark (API.md's `presence`), and what goes with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PresenceInfo {
    pub presence: &'static str,
    pub last_contact_ms: Option<u64>,
    /// (count, until_ms): until is None when no node says (it is 0 in the
    /// JSON then).
    pub waiting: Option<(usize, Option<u64>)>,
}

/// What one refresh read and worked out.
pub(crate) struct Snapshot {
    pub contacts: Arc<Vec<ContactView>>,
    pub views: Vec<View>,
    /// By the friend's key in lower case.
    pub presence: HashMap<String, PresenceInfo>,
    /// Each friend's unread messages, by key in lower case.
    pub unread: HashMap<String, usize>,
    pub outbox: Arc<OutboxSnap>,
}

/// The address of a key given as hex (rvn1), or the hex itself.
fn address_of(pub_hex: &str, contacts: &[ContactView]) -> String {
    if let Some(c) = contacts
        .iter()
        .find(|c| c.pub_hex.eq_ignore_ascii_case(pub_hex))
    {
        return c.address.clone();
    }
    hex::decode(pub_hex)
        .ok()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .map_or_else(|| pub_hex.to_owned(), |k| raven_core::encode_address(&k))
}

/// How a message travelled: a stable kind (API.md's `path_kind`) and its
/// words (`path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathLabel {
    pub kind: &'static str,
    pub text: String,
}

impl PathLabel {
    pub(crate) fn of(kind: &'static str, text: &str) -> PathLabel {
        PathLabel {
            kind,
            text: text.to_owned(),
        }
    }
}

/// Every path kind and its words (API.md lists the same).
pub(crate) const PATH_KINDS: [(&str, &str); 13] = [
    ("lan", "LAN direct"),
    ("internet", "Internet direct"),
    ("p2p", "p2p"),
    ("p2p_direct", "p2p \u{00B7} direct"),
    ("p2p_reversed", "p2p \u{00B7} reversed"),
    ("p2p_relayed", "p2p \u{00B7} relayed"),
    ("p2p_hole_punched", "p2p \u{00B7} hole punched"),
    ("websocket", "p2p \u{00B7} relayed over WebSocket"),
    ("nearby", "Bluetooth nearby"),
    ("onion", "via Tor"),
    ("friend", "Held by a friend"),
    ("handoff", "Passed on between friends"),
    ("letter", "Sealed letter with a friend"),
];

/// The words of path kind `kind`.
pub(crate) fn path_words(kind: &'static str) -> PathLabel {
    let text = PATH_KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(kind, |(_, t)| t);
    PathLabel::of(kind, text)
}

/// The words of a path kind kept as text (`desktop_private.rms`); None for
/// a kind this engine doesn't know.
fn path_of_kind(kind: &str) -> Option<PathLabel> {
    PATH_KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(k, text)| PathLabel::of(k, text))
}

/// How a carrier and raven-node's path read (`LAN direct`, `p2p · relayed`).
/// `relay_paths`: the transports of the relays raven-node uses now; a
/// relayed path while every one of them is WebSocket reads as such.
pub(crate) fn path_label(carrier: &str, path: &str, relay_paths: &[String]) -> Option<PathLabel> {
    let kind = match carrier {
        "lan_dial" | "lan" => "lan",
        "internet_dial" | "internet" => "internet",
        "nearby_dial" | "nearby" => "nearby",
        "onion_dial" | "onion" => "onion",
        "p2p_dial" | "p2p" => match path.trim() {
            "direct" => "p2p_direct",
            "reversed" => "p2p_reversed",
            "relayed"
                if !relay_paths.is_empty() && relay_paths.iter().all(|t| t.starts_with("wss")) =>
            {
                "websocket"
            }
            "relayed" => "p2p_relayed",
            "hole_punched" => "p2p_hole_punched",
            _ => "p2p",
        },
        _ => return None,
    };
    Some(path_words(kind))
}

/// How the last delivery to `peer` travelled, from raven-node's Status read
/// at `now_ms`, when that delivery came after `since_ms` (the message was
/// written then). Its age counts whole seconds, so the delivery is placed at
/// most a second late: one to the same friend in the second before the
/// message was written could be taken for it, but a delivered message is the
/// last one raven-node noted for that friend, unless a friend carried it
/// (said from the outbox before: `friend`, `handoff`, `letter`).
fn last_path_since(
    paths: &[raven_core::ipc::ContactPath],
    relay_paths: &[String],
    peer: &str,
    since_ms: u64,
    now_ms: u64,
) -> Option<PathLabel> {
    paths
        .iter()
        .find(|p| {
            p.peer_pub_hex.eq_ignore_ascii_case(peer)
                && now_ms.saturating_sub(p.age_s.saturating_mul(1000)) >= since_ms
        })
        .and_then(|p| path_label(&p.carrier, &p.path, relay_paths))
}

/// How a message friends carry travels, from raven-node's outbox: a letter
/// a friend holds, a copy passed on between friends, or a copy a friend
/// holds.
pub(crate) fn carried_label(item: &OutboxItem, letter: bool) -> Option<PathLabel> {
    if letter {
        Some(path_words("letter"))
    } else if item.in_custody > 0 && item.custody_forwarded {
        Some(path_words("handoff"))
    } else if item.in_custody > 0 {
        Some(path_words("friend"))
    } else {
        None
    }
}

/// Did the carrier raven-node's outbox lists for `item` carry the message?
/// It did once the outbox saw it delivered, and when its last attempt wrote
/// it (no receipt yet). Otherwise it is a try that reached nobody: the
/// history turns delivered before the outbox's list does (the list is read
/// up to 1.5 s old, and the worker applies an attempt's outcome when the
/// attempt ends), and field test 2026-11-02 read "Delivered · Tor" for a
/// message Tor could not reach and Bluetooth delivered.
fn listed_carrier_wrote_it(item: &OutboxItem) -> bool {
    match item.state.as_str() {
        "delivered" => true,
        "sent" => matches!(
            item.last_error_code.as_str(),
            "NO_ACK_YET" | "SEND_IN_PROGRESS"
        ),
        _ => false,
    }
}

/// A `state` event's fields (API.md): the state, its deadline while it
/// waits, and how it travels once known (`path`, `path_kind`, and the
/// friend that holds a copy, `via_name` with `via_friend`).
fn state_fields(v: &View) -> Value {
    let mut fields = json!({"id": v.id, "address": v.address, "state": v.state.as_str()});
    if let Some(until) = v.until_ms {
        fields["until_ms"] = until.into();
    }
    if let Some(path) = &v.path {
        fields["path"] = path.text.clone().into();
        fields["path_kind"] = path.kind.into();
    }
    if let Some(via) = &v.via_name {
        fields["via_name"] = via.clone().into();
        fields["via_friend"] = v.via_friend.into();
    }
    fields
}

/// A path on which a friend holds a sealed copy (or held it): `friend` or
/// `handoff` (a letter's keeper is not named).
fn held_by_friend(path: &PathLabel) -> bool {
    matches!(path.kind, "friend" | "handoff")
}

/// A friend that holds a sealed copy of a message of yours (or held it):
/// their key (hex, lower case) and their name on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    pub key: String,
    pub name: String,
}

/// The first of `holders` (keys, hex) that is a saved friend, named as on
/// this computer: API.md's `via_name`. None when no holder is known, or
/// none is a saved friend.
pub(crate) fn holder(holders: Option<&Vec<String>>, contacts: &[ContactView]) -> Option<Holder> {
    holders?.iter().find_map(|key| {
        contacts
            .iter()
            .find(|c| c.pub_hex.trim().eq_ignore_ascii_case(key.trim()))
            .map(|c| safety::line(&c.label))
            .filter(|name| !name.trim().is_empty())
            .map(|name| Holder {
                key: key.trim().to_ascii_lowercase(),
                name,
            })
    })
}

/// [`holder`]'s name.
pub(crate) fn holder_name(
    holders: Option<&Vec<String>>,
    contacts: &[ContactView],
) -> Option<String> {
    holder(holders, contacts).map(|h| h.name)
}

/// Whether the saved friend with the key `key` (hex) is one you verified
/// and have not blocked, as they are now: API.md's `via_friend`. A name
/// that is not such a friend's is never shown as one (APP-02).
pub(crate) fn verified_friend(key: &str, contacts: &[ContactView]) -> bool {
    contacts
        .iter()
        .find(|c| c.pub_hex.trim().eq_ignore_ascii_case(key.trim()))
        .is_some_and(|c| c.pinned && !c.blocked)
}

/// The state of one message from what is known of it (strongest first).
fn state_of(
    history: Option<&str>,
    outbox: Option<&OutboxItem>,
    pending: Option<&Pending>,
    now_ms: u64,
) -> (State, Option<u64>) {
    let ob = outbox.map_or("", |i| i.state.as_str());
    let outcome = pending.and_then(|p| p.outcome.as_ref());
    let until = outbox.map(|i| i.expires_at_ms).filter(|ms| *ms > 0);
    if matches!(history, Some("delivered" | "read"))
        || ob == "delivered"
        || matches!(outcome, Some(Outcome::Delivered { .. }))
    {
        return (State::Delivered, None);
    }
    if history == Some("expired") || ob == "expired" {
        return (State::TimeRanOut, None);
    }
    // A send of this run that queued nothing keeps its own word over the
    // `failed` row the engine wrote to keep it in the chat (record_not_sent).
    if matches!(outcome, Some(Outcome::NotSent { meet_first: true }))
        && matches!(history, None | Some("failed"))
        && ob.is_empty()
    {
        return (State::NotSentMeetFirst, None);
    }
    // The row that kept a send of this run as not sent has the message's
    // own id from just before the send writes over it
    // ([`Inner::own_row_named`]): it says `failed` until then.
    if history == Some("failed")
        && !matches!(ob, "failed" | "cancelled")
        && pending.is_some_and(|p| matches!(p.job, Job::Queued | Job::Running))
    {
        return (State::Sending, None);
    }
    if matches!(history, Some("failed" | "cancelled")) || matches!(ob, "failed" | "cancelled") {
        return (State::Failed, None);
    }
    if ob == "sent" || matches!(outcome, Some(Outcome::Sent)) {
        return (State::Sent, None);
    }
    if ob == "held" {
        return (State::Waiting, until);
    }
    if pending.is_some_and(|p| matches!(p.job, Job::Queued | Job::Running)) {
        return (State::Sending, None);
    }
    if ob == "queued"
        || history == Some("queued")
        || matches!(outcome, Some(Outcome::Waiting { .. }))
    {
        // Honest deadlines: past its time it is not waiting anymore, even
        // before raven-node writes `expired`.
        if until.is_some_and(|u| now_ms >= u) {
            return (State::TimeRanOut, None);
        }
        return (State::Waiting, until);
    }
    match outcome {
        Some(Outcome::NotSent { meet_first: true }) => return (State::NotSentMeetFirst, None),
        Some(Outcome::NotSent { .. } | Outcome::NodeUnavailable | Outcome::Stopped) => {
            return (State::Failed, None)
        }
        _ => {}
    }
    // A row with no delivery state (written before Raven kept one) or an
    // unknown one: it left this computer, no receipt is known.
    (State::Sent, None)
}

/// Binds this session's sends to the history rows that are theirs: the
/// oldest unbound send takes the first row of yours to the same friend that
/// is not in its snapshot, holds the same text and is no other send's. A
/// send that wrote nothing takes none (the terminal app's delivery.rs
/// `bind`).
fn bind(book: &mut MessageBook, history: &[ChatHistoryEntry]) {
    let mut taken: HashSet<String> = book.alias.keys().cloned().collect();
    // A row that keeps a waiting send is no send's own row.
    taken.extend(kept_rows(book));
    let mut new_alias = Vec::new();
    for send in book.pendings.iter_mut().filter(|p| {
        p.bound_mid.is_none() && !p.outcome.as_ref().is_some_and(Outcome::wrote_nothing)
    }) {
        let found = history.iter().find_map(|e| {
            let mid = e.message_id_hex.to_ascii_lowercase();
            let body = if e.body.is_empty() {
                &e.preview
            } else {
                &e.body
            };
            (e.direction == "out"
                && e.peer_pub_hex.eq_ignore_ascii_case(&send.peer)
                && !mid.is_empty()
                && !send.snapshot.contains(&mid)
                && !taken.contains(&mid)
                // The same text; for a photo's send, the row that holds its
                // attachment (the row keeps the stored form, whatever form
                // the send holds: attachments.rs).
                && (body.trim_end() == send.body.trim_end()
                    || crate::attachments::same_body(body, &send.body)))
            .then_some(mid)
        });
        if let Some(mid) = found {
            taken.insert(mid.clone());
            send.bound_mid = Some(mid.clone());
            // The attachment's row learns its message's id at the next look.
            if let Some(meta) = &send.attachment {
                book.att.message_named(meta.handle, &mid);
            }
            new_alias.push((mid, send.id.clone()));
        }
    }
    book.alias.extend(new_alias);
}

/// The history rows that keep this run's waiting sends as not sent
/// ([`Pending::kept`]), the ids such rows had before they took their
/// message's own ([`Pending::kept_before`]) and the rows written for
/// nothing ([`MessageBook::gone`]), lower case.
fn kept_rows(book: &MessageBook) -> HashSet<String> {
    book.pendings
        .iter()
        .flat_map(|p| [p.kept.as_deref(), p.kept_before.as_deref()])
        .flatten()
        .map(str::to_ascii_lowercase)
        .chain(book.gone.iter().cloned())
        .collect()
}

/// Every message: the history's rows in written order, then this session's
/// sends that have no row (in this read of the history). A row that holds
/// an attachment's stored form has no text here: [`Inner::attach`] gives it
/// its caption and its attachment.
pub(crate) fn views(
    book: &mut MessageBook,
    history: &[ChatHistoryEntry],
    outbox: &OutboxSnap,
    contacts: &[ContactView],
    now_ms: u64,
) -> Vec<View> {
    bind(book, history);
    let kept = kept_rows(book);
    // This run's sends that a row of this read stands for.
    let mut with_row: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(history.len() + book.pendings.len());
    for e in history {
        let mid = e.message_id_hex.to_ascii_lowercase();
        // The send it keeps shows instead (one bubble for the text).
        if kept.contains(&mid) {
            continue;
        }
        let peer = e.peer_pub_hex.to_ascii_lowercase();
        let incoming = e.direction != "out";
        // Never an attachment's stored form as text (attachments.rs).
        let text = crate::attachments::row_text(if e.body.is_empty() {
            &e.preview
        } else {
            &e.body
        });
        if incoming {
            out.push(View {
                id: mid.clone(),
                mid: Some(mid),
                address: address_of(&peer, contacts),
                peer,
                incoming,
                text,
                at_ms: e.created_at_ms,
                state: State::Delivered,
                until_ms: None,
                path: None,
                via_name: None,
                via_friend: false,
                delivered_at_ms: None,
                attempts: None,
                history: Some(e.delivery.clone()),
                outbox: None,
                pending: None,
                attachment: None,
            });
            continue;
        }
        let pending = book
            .alias
            .get(&mid)
            .and_then(|id| book.pendings.iter().find(|p| &p.id == id))
            .cloned();
        if let Some(p) = &pending {
            with_row.insert(p.id.clone());
        }
        // The deadline the outbox applies (with the long message horizon
        // live, 7 days after it was written, not its envelope's day: E1).
        let item = outbox.items.get(&mid).cloned().map(|mut i| {
            i.expires_at_ms = bridge::waits_until(&i, Some(e.created_at_ms));
            i
        });
        let (state, until_ms) =
            state_of(Some(&e.delivery), item.as_ref(), pending.as_ref(), now_ms);
        let letter = outbox.letters.contains(&mid);
        let mut path = match pending.as_ref().and_then(|p| p.outcome.as_ref()) {
            Some(Outcome::Delivered { path }) if !path.text.is_empty() => Some(path.clone()),
            _ => item.as_ref().and_then(|i| {
                // Friends carry it (held, passed on, or a letter): said
                // while it waits too; else how the last write travelled.
                carried_label(i, letter).or_else(|| {
                    (matches!(state, State::Sent | State::Delivered) && listed_carrier_wrote_it(i))
                        .then(|| path_label(&i.carrier, &i.path, &[]))
                        .flatten()
                })
            }),
        };
        // The friend that holds a sealed copy, by name (raven-node's route
        // record names who took it).
        let mut via = path
            .as_ref()
            .filter(|l| held_by_friend(l))
            .and_then(|_| holder(outbox.holders.get(&mid), contacts));
        // A message of this session: friends carrying it is kept from when
        // it was seen; once raven-node's outbox delivered it, its last path
        // to the friend (a delivery after the message was written), read
        // once.
        if let Some(p) = pending.as_ref() {
            let carried = path
                .clone()
                .filter(|l| matches!(l.kind, "friend" | "handoff" | "letter"));
            let found = match (&p.path, carried, state) {
                (Some(_), _, _) => None,
                (None, Some(l), _) => Some(l),
                (None, None, State::Delivered) => path.clone(),
                _ => None,
            };
            if let Some(send) = book.pendings.iter_mut().find(|s| s.id == p.id) {
                if let Some(found) = found {
                    send.path = Some(found);
                }
                // Who held it is kept with the path: the record that names
                // them is gone once it is delivered.
                if send.via.is_none() {
                    send.via.clone_from(&via);
                }
            }
            let kept = book.pendings.iter().find(|s| s.id == p.id);
            let kept_path = kept.and_then(|s| s.path.clone());
            if kept_path.is_some() && (state == State::Delivered || path.is_none()) {
                path = kept_path;
            }
            if via.is_none() {
                via = kept.and_then(|s| s.via.clone());
            }
        }
        if !path.as_ref().is_some_and(held_by_friend) {
            via = None;
        }
        // Whether that friend is verified and not blocked, as now (also
        // for a name kept from earlier in the run).
        let via_friend = via
            .as_ref()
            .is_some_and(|h| verified_friend(&h.key, contacts));
        out.push(View {
            id: pending
                .as_ref()
                .map_or_else(|| mid.clone(), |p| p.id.clone()),
            mid: Some(mid),
            address: address_of(&peer, contacts),
            peer,
            incoming,
            text,
            at_ms: e.created_at_ms,
            state,
            until_ms,
            path,
            via_name: via.map(|h| h.name),
            via_friend,
            delivered_at_ms: None,
            attempts: item.as_ref().map(|i| i.attempts).filter(|n| *n > 0),
            history: Some(e.delivery.clone()),
            outbox: item,
            pending,
            attachment: None,
        });
    }
    // A send that still runs shows without its row too: this read of the
    // history can be older than the row's change of id.
    for p in book
        .pendings
        .iter()
        .filter(|p| p.bound_mid.is_none() || (p.job != Job::Done && !with_row.contains(&p.id)))
    {
        let (state, until_ms) = state_of(None, None, Some(p), now_ms);
        let path = match &p.outcome {
            Some(Outcome::Delivered { path }) if !path.text.is_empty() => Some(path.clone()),
            _ => None,
        };
        out.push(View {
            id: p.id.clone(),
            mid: None,
            peer: p.peer.clone(),
            address: p.address.clone(),
            incoming: false,
            // A photo's send shows its caption and its attachment.
            text: crate::attachments::pending_text(p),
            at_ms: p.created_ms,
            state,
            until_ms,
            path,
            via_name: None,
            via_friend: false,
            delivered_at_ms: None,
            attempts: None,
            history: None,
            outbox: None,
            pending: Some(p.clone()),
            attachment: p.attachment.as_ref().map(crate::attachments::AttView::of),
        });
    }
    out
}

/// Each saved friend's mark, from their addresses, their messages and this
/// session's touches (the terminal app's presence.rs).
fn presence_map(
    book: &MessageBook,
    contacts: &[ContactView],
    views: &[View],
    now_ms: u64,
) -> HashMap<String, PresenceInfo> {
    let mut out = HashMap::new();
    for c in contacts {
        let peer = c.pub_hex.to_ascii_lowercase();
        let theirs: Vec<&View> = views.iter().filter(|v| v.peer == peer).collect();
        let newest = theirs.iter().map(|v| v.at_ms.min(now_ms)).max();
        // The friend was last heard from: a message from them, or one of
        // yours they confirmed. Kept in the history, so a friend whose
        // messages came before this engine's first look still counts as in
        // touch (E1: "No recent contact" beside their messages).
        let heard = theirs
            .iter()
            .filter(|v| v.incoming || v.state == State::Delivered)
            .map(|v| v.at_ms.min(now_ms))
            .max();
        let heard_recently =
            heard.filter(|ms| now_ms.saturating_sub(*ms) < IN_TOUCH_FOR.as_millis() as u64);
        let waiting: Vec<&&View> = theirs
            .iter()
            .filter(|v| !v.incoming && v.state == State::Waiting)
            .collect();
        let until = waiting.iter().filter_map(|v| v.until_ms).min();
        let touch = book
            .touches
            .get(&peer)
            .filter(|(at, _)| at.elapsed() < IN_TOUCH_FOR)
            .map(|(_, ms)| *ms)
            .max(heard_recently);
        let no_address = [&c.lan_dial, &c.internet_dial, &c.p2p]
            .iter()
            .all(|r| r.trim().is_empty());
        let info = if no_address {
            PresenceInfo {
                presence: "no_address",
                last_contact_ms: heard,
                waiting: None,
            }
        } else if !waiting.is_empty() {
            PresenceInfo {
                presence: "waiting",
                last_contact_ms: touch.or(newest),
                waiting: Some((waiting.len(), until)),
            }
        } else if let Some(ms) = touch {
            PresenceInfo {
                presence: "in_touch",
                last_contact_ms: Some(ms),
                waiting: None,
            }
        } else {
            PresenceInfo {
                presence: "none",
                last_contact_ms: heard,
                waiting: None,
            }
        };
        out.insert(peer, info);
    }
    out
}

/// Each saved friend's unread messages, as the terminal app counts them
/// (`bridge::unread`): theirs after the one their marker names.
fn unread_map(
    contacts: &[ContactView],
    views: &[View],
    marks: &ReadMarks,
) -> HashMap<String, usize> {
    contacts
        .iter()
        .map(|c| {
            let peer = c.pub_hex.to_ascii_lowercase();
            let rows = views
                .iter()
                .filter(|v| v.peer == peer)
                .map(|v| bridge::Row {
                    id: v.mid.as_deref().unwrap_or_default(),
                    outgoing: !v.incoming,
                    at_ms: v.at_ms,
                });
            let n = bridge::unread(rows, marks.get(&peer));
            (peer, n)
        })
        .collect()
}

impl Inner {
    /// Reads the profile (cached reads), works out every message's state and
    /// each friend's mark and unread count, and emits the events for what
    /// changed since the last time. The first time only notes what is there.
    pub(crate) fn refresh(&self, outbox_age: Duration) -> Result<Snapshot, ApiError> {
        let contacts = self.contacts()?;
        let (history, row_atts) = self.history_shown()?;
        let outbox = self.outbox(outbox_age);
        let marks = self.read_marks();
        let now = now_ms();
        let mut book = lock(&self.book);
        let mut views = views(&mut book, &history, &outbox, &contacts, now);
        // Each row that carries a photo gets it, with where it stands, before
        // anything looks at the rows' states: a photo of yours reads
        // delivered only once the friend has every byte (attachments.rs). A
        // profile without attachments pays nothing here.
        self.attach(&mut book.att, &mut views, &row_atts, now);
        self.label_outbox_deliveries(&mut book, &mut views);
        self.apply_deliveries(&mut book, &mut views, now);
        self.observe_messages(&mut book, &views, now);
        self.observe_attachments(&mut book.att, &views);
        let presence = presence_map(&book, &contacts, &views, now);
        self.observe_presence(&mut book, &contacts, &presence);
        let unread = unread_map(&contacts, &views, &marks);
        self.observe_unread(&mut book, &contacts, &unread);
        Ok(Snapshot {
            contacts,
            views,
            presence,
            unread,
            outbox,
        })
    }

    /// The messages of this session raven-node's outbox delivered with no
    /// path known: its last path to the friend, from one fresh Status, when
    /// that delivery came after the message was written (kept with the
    /// message from then on).
    fn label_outbox_deliveries(&self, book: &mut MessageBook, views: &mut [View]) {
        // Yours sent by another program on this profile since the first
        // look: the path read for it before, else it is due once delivered
        // (looked up once).
        let mut foreign_due: Vec<usize> = Vec::new();
        for (i, v) in views.iter_mut().enumerate() {
            if v.incoming || v.pending.is_some() || v.path.is_some() {
                continue;
            }
            let new = book
                .observed
                .as_ref()
                .is_some_and(|o| !o.states.contains_key(&v.id));
            match book.foreign_paths.get(&v.id) {
                Some(found) => v.path = found.clone(),
                None if (new || book.foreign.contains(&v.id)) && v.state == State::Delivered => {
                    foreign_due.push(i)
                }
                None => {}
            }
        }
        let due: Vec<usize> = views
            .iter()
            .enumerate()
            .filter(|(_, v)| {
                v.state == State::Delivered
                    && v.path.is_none()
                    && v.pending.as_ref().is_some_and(|p| p.path.is_none())
            })
            .map(|(i, _)| i)
            .collect();
        if due.is_empty() && foreign_due.is_empty() {
            return;
        }
        let Ok(dir) = self.data_dir() else {
            return;
        };
        let probe = crate::node::probe(dir);
        let now = now_ms();
        for i in due {
            let v = &mut views[i];
            let Some(p) = v.pending.as_ref() else {
                continue;
            };
            let Some(found) = last_path_since(
                &probe.last_paths,
                &probe.relay_paths,
                &v.peer,
                p.created_ms,
                now,
            ) else {
                continue;
            };
            if let Some(send) = book.pendings.iter_mut().find(|s| s.id == p.id) {
                send.path = Some(found.clone());
            }
            v.path = Some(found);
        }
        for i in foreign_due {
            let v = &mut views[i];
            let found =
                last_path_since(&probe.last_paths, &probe.relay_paths, &v.peer, v.at_ms, now);
            book.foreign_paths.insert(v.id.clone(), found.clone());
            v.path = found;
        }
    }

    /// The delivered messages of yours: each takes the way it travelled
    /// and when its receipt came from `desktop_private.rms` when nothing
    /// newer says (E1: path chips were gone after a restart), and what this
    /// look learned goes there (a receipt seen now: a message that turned
    /// delivered since the last look, or one of this run's sends when its
    /// job ended). The first look only reads.
    fn apply_deliveries(&self, book: &mut MessageBook, views: &mut [View], now: u64) {
        let Ok(dir) = self.data_dir() else {
            return;
        };
        let baseline = book.observed.is_none();
        let observed: HashMap<String, State> = book
            .observed
            .as_ref()
            .map(|o| {
                o.states
                    .iter()
                    .map(|(id, (state, _, _))| (id.clone(), *state))
                    .collect()
            })
            .unwrap_or_default();
        let deliveries =
            book.deliveries
                .get_or_insert_with(|| match crate::settings::load_deliveries(dir) {
                    Ok(records) => Deliveries {
                        records,
                        readable: true,
                        changed: false,
                    },
                    Err(_) => Deliveries::default(),
                });
        for v in views
            .iter_mut()
            .filter(|v| !v.incoming && v.state == State::Delivered)
        {
            let Some(mid) = v.mid.clone() else {
                continue;
            };
            let known = deliveries.records.get(&mid).cloned().unwrap_or_default();
            let mut record = known.clone();
            match &v.path {
                None => v.path = record.path_kind.as_deref().and_then(path_of_kind),
                Some(path) => record.path_kind = Some(path.kind.to_owned()),
            }
            if record.at_ms.is_none() && !baseline {
                let job_end = v
                    .pending
                    .as_ref()
                    .and_then(|p| match (&p.outcome, p.finished) {
                        (Some(Outcome::Delivered { .. }), Some(at)) => {
                            Some(now.saturating_sub(at.elapsed().as_millis() as u64))
                        }
                        _ => None,
                    });
                let turned = observed.get(&v.id).is_none_or(|s| *s != State::Delivered);
                record.at_ms = job_end.or(turned.then_some(now));
            }
            v.delivered_at_ms = record.at_ms;
            if record != known {
                deliveries.records.insert(mid, record);
                deliveries.changed = true;
            }
        }
        if deliveries.readable && deliveries.changed {
            let kept: HashSet<&str> = views.iter().filter_map(|v| v.mid.as_deref()).collect();
            if crate::settings::save_deliveries(dir, &deliveries.records, &|id| kept.contains(id))
                .is_ok()
            {
                deliveries.changed = false;
            }
        }
    }

    fn observe_messages(&self, book: &mut MessageBook, views: &[View], now: u64) {
        let baseline = book.observed.is_none();
        let observed = book.observed.get_or_insert_with(Observed::default);
        let mut touched: Vec<String> = Vec::new();
        let mut foreign: Vec<String> = Vec::new();
        for v in views {
            if v.incoming {
                if observed.incoming.insert(v.id.clone()) && !baseline {
                    touched.push(v.peer.clone());
                    self.emit("incoming", json!({"message": v.json()}));
                }
                continue;
            }
            let attempts = v.attempts.unwrap_or(0);
            let before = observed
                .states
                .insert(v.id.clone(), (v.state, attempts, v.until_ms));
            // Which friend holds it, and whether they are a verified friend
            // you have not blocked: a change is told with the state (the
            // name is kept once known, so it never goes back to none).
            let holder_new = match &v.via_name {
                Some(name) => {
                    let told = (name.clone(), v.via_friend);
                    observed.holders.insert(v.id.clone(), told.clone()).as_ref() != Some(&told)
                }
                None => false,
            };
            if baseline {
                if v.state == State::Delivered {
                    observed.receipts.insert(v.id.clone());
                }
                continue;
            }
            match before {
                Some((state, old_attempts, old_until)) if state == v.state => {
                    if v.state == State::Waiting && attempts > old_attempts {
                        self.emit(
                            "retry",
                            json!({"id": v.id, "address": v.address, "attempts": attempts}),
                        );
                    }
                    // A waiting message whose deadline became known (or
                    // changed) after it started waiting: the apps' "until"
                    // follows it (E1: "Waiting for … · until –"). So does a
                    // friend that took a copy of it (`via_name`).
                    let until_new = v.state == State::Waiting
                        && v.until_ms.is_some()
                        && v.until_ms != old_until;
                    if until_new || holder_new {
                        self.emit("state", state_fields(v));
                    }
                }
                _ => {
                    // Yours, sent by another program on this profile (the
                    // terminal app, the CLI): the open chat shows it at once,
                    // as it shows its own sends (E1).
                    if before.is_none() && v.pending.is_none() {
                        foreign.push(v.id.clone());
                        self.emit("outgoing", json!({"message": v.json()}));
                    }
                    if v.state == State::Delivered && observed.receipts.insert(v.id.clone()) {
                        // Only a verified, signed receipt makes a row
                        // delivered (raven-core); it is told first.
                        let ms = match &v.pending {
                            Some(p) => p
                                .finished
                                .unwrap_or_else(Instant::now)
                                .saturating_duration_since(p.started)
                                .as_millis() as u64,
                            None => now.saturating_sub(v.at_ms),
                        };
                        let mut receipt = json!({"id": v.id, "address": v.address,
                               "path": v.path.as_ref().map(|p| p.text.clone()).unwrap_or_default(),
                               "path_kind": v.path.as_ref().map_or("", |p| p.kind),
                               "ms": ms});
                        if let Some(at) = v.late_delivery() {
                            receipt["delivered_at_ms"] = at.into();
                        }
                        if let Some(via) = &v.via_name {
                            receipt["via_name"] = via.clone().into();
                            receipt["via_friend"] = v.via_friend.into();
                        }
                        self.emit("receipt", receipt);
                        touched.push(v.peer.clone());
                    }
                    self.emit("state", state_fields(v));
                }
            }
        }
        for peer in touched {
            book.touches.insert(peer, (Instant::now(), now));
        }
        book.foreign.extend(foreign);
    }

    fn observe_presence(
        &self,
        book: &mut MessageBook,
        contacts: &[ContactView],
        presence: &HashMap<String, PresenceInfo>,
    ) {
        let Some(observed) = book.observed.as_mut() else {
            return;
        };
        let first = observed.presence.is_empty();
        for c in contacts {
            let peer = c.pub_hex.to_ascii_lowercase();
            let Some(info) = presence.get(&peer) else {
                continue;
            };
            let before = observed.presence.insert(peer, info.presence);
            if !first && before.is_some_and(|b| b != info.presence) {
                self.emit(
                    "presence",
                    json!({"address": c.address, "presence": info.presence}),
                );
            }
        }
    }

    /// An `unread` event for each friend whose count changed since the last
    /// look (a message came, or a chat was read here or in the terminal
    /// app); the first look only notes the counts.
    fn observe_unread(
        &self,
        book: &mut MessageBook,
        contacts: &[ContactView],
        unread: &HashMap<String, usize>,
    ) {
        let Some(observed) = book.observed.as_mut() else {
            return;
        };
        let first = observed.unread.is_empty();
        for c in contacts {
            let peer = c.pub_hex.to_ascii_lowercase();
            let Some(&n) = unread.get(&peer) else {
                continue;
            };
            let before = observed.unread.insert(peer, n);
            if !first && before != Some(n) {
                self.emit("unread", json!({"address": c.address, "unread": n}));
            }
        }
    }

    /// `messages.mark_read`: the friend's chat read up to the message `id`
    /// (a session id or a history row id; default the newest), in this app
    /// and the terminal app. The marker names the newest history row up to
    /// there (a send of this run with no row yet leaves the one before it),
    /// and never moves back. A marker that could not be saved counts in this
    /// run, and `note` says why.
    pub(crate) fn messages_mark_read(&self, args: &Args) -> OpResult {
        let address = args.str("address")?;
        let upto = args.opt_str("id")?.map(|s| s.trim().to_ascii_lowercase());
        let c = self.contact(address)?;
        let dir = self.data_dir()?.to_path_buf();
        let peer = c.pub_hex.to_ascii_lowercase();
        let snap = self.refresh(Duration::from_millis(1500))?;
        let theirs: Vec<&View> = snap.views.iter().filter(|v| v.peer == peer).collect();
        let end = match &upto {
            None => theirs.len(),
            Some(id) => {
                theirs
                    .iter()
                    .position(|v| v.id == *id || v.mid.as_deref() == Some(id.as_str()))
                    .ok_or_else(|| {
                        ApiError::new(
                            code::BAD_REQUEST,
                            "That message isn't on this computer anymore.",
                            format!("no message {} with this friend", safety::line(id)),
                        )
                    })?
                    + 1
            }
        };
        let newest = theirs[..end].iter().rev().find_map(|v| {
            v.mid.as_ref().map(|mid| ReadMark {
                id: mid.clone(),
                at_ms: Some(v.at_ms),
            })
        });
        let mut result = json!({"address": c.address});
        if let Some(mark) = newest {
            let place = |id: &str| {
                theirs
                    .iter()
                    .position(|v| v.mid.as_deref().is_some_and(|m| m.eq_ignore_ascii_case(id)))
            };
            match bridge::mark_read(&dir, &peer, mark.clone(), &place) {
                Ok(_) => {
                    lock(&self.marks_unsaved).remove(&peer);
                }
                Err(why) => {
                    lock(&self.marks_unsaved).insert(peer.clone(), mark);
                    result["note"] = format!("read marker not saved: {why}").into();
                }
            }
            self.invalidate_read_marks();
        }
        // The count as it stands now (an `unread` event says the change).
        let snap = self.refresh(Duration::from_millis(1500))?;
        result["unread"] = snap.unread.get(&peer).copied().unwrap_or(0).into();
        Ok(result)
    }

    /// The message with `id` (a session id or a history row id).
    fn find_view(&self, id: &str) -> Result<(Snapshot, View), ApiError> {
        let snap = self.refresh(Duration::from_millis(500))?;
        let want = id.trim().to_ascii_lowercase();
        let view = snap
            .views
            .iter()
            .find(|v| v.id == want || v.mid.as_deref() == Some(want.as_str()))
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    code::BAD_REQUEST,
                    "That message isn't on this computer anymore.",
                    format!("no message {}", safety::line(id)),
                )
            })?;
        Ok((snap, view))
    }

    pub(crate) fn messages_history(&self, args: &Args) -> OpResult {
        let address = args.str("address")?;
        let before = args
            .opt_str("before")?
            .map(|s| s.trim().to_ascii_lowercase());
        let limit = args
            .opt_u64("limit")?
            .unwrap_or(HISTORY_DEFAULT)
            .clamp(1, HISTORY_MAX) as usize;
        let c = self.contact(address)?;
        let snap = self.refresh(Duration::from_millis(1500))?;
        let (replaced, hidden) = {
            let dir = self.data_dir()?;
            let mut book = lock(&self.book);
            let hidden = book
                .hidden
                .get_or_insert_with(|| crate::settings::load_hidden(dir).into_iter().collect())
                .clone();
            (book.replaced.clone(), hidden)
        };
        let peer = c.pub_hex.to_ascii_lowercase();
        let mut theirs: Vec<&View> = snap
            .views
            .iter()
            .filter(|v| {
                v.peer == peer
                    && !replaced.contains(&v.id)
                    && !hidden.contains(&v.id)
                    && !v.mid.as_ref().is_some_and(|m| hidden.contains(m))
            })
            .collect();
        if let Some(before) = before {
            if let Some(cut) = theirs
                .iter()
                .position(|v| v.id == before || v.mid.as_deref() == Some(before.as_str()))
            {
                theirs.truncate(cut);
            }
        }
        let start = theirs.len().saturating_sub(limit);
        let list: Vec<Value> = theirs[start..].iter().map(|v| v.json()).collect();
        Ok(json!({"messages": list}))
    }

    pub(crate) fn messages_send(&self, args: &Args) -> OpResult {
        let address = args.str("address")?;
        let text = args.str("text")?.to_owned();
        self.identity()?;
        let c = self.contact(address)?;
        if c.blocked {
            return Err(ApiError::of(
                code::CONTACT_BLOCKED,
                "the friend is on this profile's block list",
            ));
        }
        check_text(&text)?;
        let pending = self.take_send(&c, text, None)?;
        let view = View {
            id: pending.id.clone(),
            mid: None,
            peer: pending.peer.clone(),
            address: pending.address.clone(),
            incoming: false,
            text: pending.body.clone(),
            at_ms: pending.created_ms,
            state: State::Sending,
            until_ms: None,
            path: None,
            via_name: None,
            via_friend: false,
            delivered_at_ms: None,
            attempts: None,
            history: None,
            outbox: None,
            pending: None,
            attachment: None,
        };
        Ok(json!({"message": view.json()}))
    }

    /// Takes a send to the friend `c` in: this session's message from here
    /// on, kept as not sent until it goes, and handed to that friend's
    /// worker. `body` is the text `messages.send` checked, or, for a photo
    /// (`attachments.send`), the stored form of the attachment `attachment`:
    /// engine-made text that `check_text` would refuse, and that never
    /// travels (the offer is made again from the attachment's row when the
    /// send's turn comes: [`Self::send_now`]).
    pub(crate) fn take_send(
        &self,
        c: &ContactView,
        body: String,
        attachment: Option<Arc<crate::attachments::Meta>>,
    ) -> Result<Pending, ApiError> {
        send_note(&c.pub_hex, "a send asked");
        // One send is taken in at a time, up to its keeping row (`send_intake`).
        let intake = lock(&self.send_intake);
        // The first look at the profile only notes what is there: take it
        // before this send exists, so its receipt is always news. Within
        // Keep watch's pause it keeps to the pause's budget, and a send is
        // not taken without it once the budget is nearly spent (it could
        // take an older row of the same text for its own).
        let read = self.within_pause(|| {
            let _ = self.refresh(Duration::from_millis(1500));
            self.history()
        });
        let history = match read {
            Some(Ok(history)) => history,
            Some(Err(e)) if crate::node::pause_deadline(self).is_none() => return Err(e),
            _ => {
                send_note(&c.pub_hex, "a send refused: the pause's time was up");
                return Err(crate::node::client_paused_error());
            }
        };
        let snapshot: HashSet<String> = history
            .iter()
            .filter(|e| e.direction == "out" && e.peer_pub_hex.eq_ignore_ascii_case(&c.pub_hex))
            .map(|e| e.message_id_hex.to_ascii_lowercase())
            .collect();
        let pending = {
            let mut book = lock(&self.book);
            book.next += 1;
            let p = Pending {
                id: format!("pending-{}", book.next),
                peer: c.pub_hex.to_ascii_lowercase(),
                address: c.address.clone(),
                body,
                created_ms: now_ms(),
                started: Instant::now(),
                snapshot,
                bound_mid: None,
                job: Job::Queued,
                outcome: None,
                raw: String::new(),
                path: None,
                via: None,
                finished: None,
                kept: None,
                kept_before: None,
                told: false,
                attachment,
            };
            if let Some(observed) = book.observed.as_mut() {
                observed
                    .states
                    .insert(p.id.clone(), (State::Sending, 0, None));
            }
            // The app is told `sending` for its photo with the row this
            // answers: every change from there is an `attachment` event.
            if p.attachment.is_some() {
                book.att.sending(&p.id);
            }
            book.pendings.push(p.clone());
            p
        };
        // Taken: on this computer from here on, whenever the app ends (a
        // quit right after Send, a crash, iOS ending the app). A send asked
        // as Keep watch's pause runs keeps to its budget (`within_pause`).
        if self
            .within_pause(|| self.keep_until_sent(&pending.id))
            .is_none()
        {
            send_note(
                &pending.peer,
                &format!(
                    "{} not kept at its intake: the pause's time was up",
                    pending.id
                ),
            );
        }
        drop(intake);
        self.emit(
            "send_started",
            json!({"id": pending.id, "address": pending.address}),
        );
        let before = self.enqueue_send(&pending.id, &pending.peer)?;
        send_note(
            &pending.peer,
            &format!("{} accepted, {before} before it", pending.id),
        );
        Ok(pending)
    }

    /// Hands a send to `peer`'s queue: after that friend's sends asked for
    /// before it, beside every other friend's (the send lock is per friend
    /// too, `PeerSendLock`). One worker for everybody held a message to one
    /// friend until a Tor send to another ended (the owner's four-device
    /// test, 2026-11-01). `Ok`: how many of the friend's sends are before
    /// it, waiting or on their way.
    fn enqueue_send(&self, id: &str, peer: &str) -> Result<usize, ApiError> {
        // A photo's send goes alone: its bytes ride the link right behind
        // its offer's answer (attachments.rs).
        let alone = lock(&self.book)
            .pendings
            .iter()
            .any(|p| p.id == id && p.attachment.is_some());
        let mut queues = lock(&self.send_queues);
        if alone {
            queues.alone.insert(id.to_owned());
        }
        self.enqueue_locked(&mut queues, id, peer, false)
    }

    /// [`Self::enqueue_send`] with the queues held; `first`: before the
    /// friend's other waiting sends (one that was held back goes in the
    /// order it was written).
    fn enqueue_locked(
        &self,
        queues: &mut SendQueues,
        id: &str,
        peer: &str,
        first: bool,
    ) -> Result<usize, ApiError> {
        let before = Self::queue_locked(queues, id, peer, first);
        if let Err(e) = self.start_sends_locked(queues, peer) {
            // Not this one's turn yet: it waits, and goes when a send of
            // the friend's that runs ends. No send runs: nothing takes it.
            let waits = queues.flying.get(peer).copied().unwrap_or(0) > 0;
            if !waits {
                if let Some(queue) = queues.by_peer.get_mut(peer) {
                    queue.retain(|q| q != id);
                    if queue.is_empty() {
                        queues.by_peer.remove(peer);
                    }
                }
                queues.alone.remove(id);
                return Err(e);
            }
        }
        Ok(before)
    }

    /// Puts a send into its friend's queue and starts nothing. How many of
    /// the friend's sends are before it, waiting or on their way.
    fn queue_locked(queues: &mut SendQueues, id: &str, peer: &str, first: bool) -> usize {
        let flying = queues.flying.get(peer).copied().unwrap_or(0);
        let queue = queues.by_peer.entry(peer.to_owned()).or_default();
        if first {
            queue.push_front(id.to_owned());
            0
        } else {
            queue.push_back(id.to_owned());
            queue.len() - 1 + flying
        }
    }

    /// Starts the friend's next waiting send when its turn has come, each on
    /// a thread of its own ([`send_job`]).
    ///
    /// Its turn has come when the send started before it has sealed its
    /// message and is on its way over Tor, or has ended; so a friend's
    /// messages are sealed, and written to the link, in the order they were
    /// asked for. Until 2026-11-16 the next one started only when the one
    /// before it had its answer, and a burst of texts cost one Tor round
    /// trip more for every message before it (five texts on a round trip of
    /// 0.7 s: the fifth was delivered after 5 s). raven-node carries
    /// [`SENDS_ON_THEIR_WAY`] batches on one kept Tor link at once and gives
    /// each its own answers, so each text is now answered about one round
    /// trip after it was written. A send that starts while one before it
    /// has no answer yet takes that message along, before its own (ash,
    /// `send_indexed_text`), so a link that closes under a burst never lets
    /// a later message reach the friend before an earlier one.
    ///
    /// Over any other way a send still waits for the end of the one before
    /// it (a link on the local network is answered in milliseconds, and
    /// each dial is a link of its own there). A photo's send goes alone.
    fn start_sends_locked(&self, queues: &mut SendQueues, peer: &str) -> Result<(), ApiError> {
        if queues.sealing.contains_key(peer) {
            return Ok(());
        }
        // An older send of the friend's is held back: the newer ones wait
        // behind it, and its release puts it before them (a resume, an
        // unlock, the watcher's look), so none is sealed before it.
        if queues.held.iter().any(|(_, p)| p == peer) {
            return Ok(());
        }
        let flying = queues.flying.get(peer).copied().unwrap_or(0);
        let Some(id) = queues.by_peer.get(peer).and_then(|q| q.front().cloned()) else {
            if flying == 0 {
                queues.by_peer.remove(peer);
            }
            return Ok(());
        };
        let alone = queues.alone.contains(&id);
        if !turn_has_come(flying, alone, queues.alone_runs.contains(peer)) {
            return Ok(());
        }
        if let Some(queue) = queues.by_peer.get_mut(peer) {
            queue.pop_front();
        }
        *queues.flying.entry(peer.to_owned()).or_insert(0) += 1;
        queues.sealing.insert(peer.to_owned(), id.clone());
        if alone {
            queues.alone_runs.insert(peer.to_owned());
        }
        let (me, friend, job) = (self.me.clone(), peer.to_owned(), id.clone());
        self.workers.starting(crate::node::Work::Send);
        let started = std::thread::Builder::new()
            .name("raven-client-send".into())
            .spawn(move || send_job(me, friend, job, alone));
        if let Err(e) = started {
            self.workers.not_started(crate::node::Work::Send);
            // As it was: the send waits at the head of the queue.
            if let Some(queue) = queues.by_peer.get_mut(peer) {
                queue.push_front(id);
            }
            match queues.flying.get_mut(peer) {
                Some(n) if *n > 1 => *n -= 1,
                _ => {
                    queues.flying.remove(peer);
                }
            }
            queues.sealing.remove(peer);
            if alone {
                queues.alone_runs.remove(peer);
            }
            return Err(ApiError::internal(format!("send worker: {e}")));
        }
        Ok(())
    }

    /// The send `id` to `peer` is sealed and on its way over Tor
    /// (`bridge::note_on_its_way`): the friend's next send may start.
    fn send_on_its_way(&self, peer: &str, id: &str) {
        let mut queues = lock(&self.send_queues);
        if queues.sealing.get(peer).is_some_and(|s| s == id) {
            queues.sealing.remove(peer);
        }
        let _ = self.start_sends_locked(&mut queues, peer);
    }

    /// The send `id` to `peer` ended (`alone`: it ran alone): the friend's
    /// next send may start, and a friend with none left is forgotten.
    fn send_ended(&self, peer: &str, id: &str, alone: bool) {
        let mut queues = lock(&self.send_queues);
        match queues.flying.get_mut(peer) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                queues.flying.remove(peer);
            }
        }
        if queues.sealing.get(peer).is_some_and(|s| s == id) {
            queues.sealing.remove(peer);
        }
        if alone {
            queues.alone_runs.remove(peer);
        }
        let _ = self.start_sends_locked(&mut queues, peer);
        if queues.by_peer.get(peer).is_some_and(VecDeque::is_empty)
            && !queues.flying.contains_key(peer)
        {
            queues.by_peer.remove(peer);
        }
    }

    /// Whether a send would be held back now ([`Outcome::HeldBack`]): Lock
    /// v2 holds the profile, `node.pause` holds the app's own node, or the
    /// node Keep watch runs is not running (it asks the node).
    pub(crate) fn sends_held_back(&self) -> bool {
        self.sends_held_back_with(None)
    }

    /// [`Self::sends_held_back`], with whether Keep watch's node runs as a
    /// probe just said (`Some`), else asked here. Never called with the
    /// send queues locked: asking that node may take a ping's timeout.
    pub(crate) fn sends_held_back_with(&self, node_runs: Option<bool>) -> bool {
        self.locked()
            || crate::node::paused_here(self)
            || crate::node::waits_for_keep_watch_with(self, node_runs)
    }

    /// A send the worker held back ([`Outcome::HeldBack`]; `raw` says why)
    /// waits with the others until [`Self::release_held_sends`]. A pause
    /// that ended meanwhile (its resume let the others go before this one
    /// came back) lets it go again at once, after the friend's older sends
    /// still held; a lock refusal always waits for the unlock (or the
    /// watcher's next look), also a lock this engine has not seen itself
    /// (`raven lock` elsewhere).
    ///
    /// A held send may wait while the app is ended (iOS ends a suspended
    /// app at will): it is kept as not sent until it goes
    /// ([`Self::keep_until_sent`]).
    fn hold_send(&self, id: &str, peer: &str, raw: &str) {
        let by_lock = raw.contains(raven_core::privacy::LOCKED_V2_TEXT) || self.locked();
        // Asked before the queues are locked (a question to Keep watch's
        // node may take its timeout).
        let held_back = by_lock || self.sends_held_back();
        let (held, behind_held) = {
            let mut queues = lock(&self.send_queues);
            if held_back || self.enqueue_locked(&mut queues, id, peer, true).is_err() {
                queues.held.push((id.to_owned(), peer.to_owned()));
                (Some(queues.held.len()), false)
            } else {
                (None, queues.held.iter().any(|(_, p)| p == peer))
            }
        };
        let Some(waiting) = held else {
            if behind_held {
                // Its older ones go first, then it (start_sends_locked).
                send_note(peer, &format!("{id} goes again after the held ones"));
                self.release_held_sends();
            } else {
                send_note(peer, &format!("{id} goes again at once"));
            }
            return;
        };
        let why = if by_lock {
            "locked"
        } else if crate::node::paused_here(self) {
            "paused"
        } else if crate::node::node_elsewhere() {
            "waiting for Keep watch"
        } else {
            "paused"
        };
        send_note(peer, &format!("{id} held back ({why}), {waiting} held"));
        // Kept on disk, unless it was at its intake. Within Keep watch's
        // pause no lock is waited for past its budget, and none is taken
        // once it is nearly spent: iOS may suspend the app once the pause
        // answered (`within_pause`).
        if self.within_pause(|| self.keep_until_sent(id)).is_none() {
            let unkept = lock(&self.book)
                .pendings
                .iter()
                .any(|p| p.id == id && p.unkept());
            if unkept {
                send_note(peer, &format!("{id} not kept: the pause's time was up"));
            }
        }
        // What held it back may have ended before it was among the held
        // ones (a resume's release found none): it goes now. Not after a
        // lock's refusal: the unlock lets it go.
        if !by_lock && !self.sends_held_back() {
            self.release_held_sends();
        }
    }

    /// The node runs and the profile is open again (`node.resume`,
    /// `node.start`, the unlock, the watcher's look): every send held back
    /// goes to its friend's worker again, before that friend's newer ones,
    /// in the order they were written. Nothing while anything still holds
    /// them back. `true`: some went.
    pub(crate) fn release_held_sends(&self) -> bool {
        self.release_held_sends_with(None)
    }

    /// [`Self::release_held_sends`], with whether Keep watch's node runs as
    /// the watcher's beat just saw it (`Some`), else asked here. The
    /// question is asked with the queues unlocked; a send held meanwhile
    /// goes with the others, and one that goes while the node stopped
    /// meanwhile is held again by its worker.
    pub(crate) fn release_held_sends_with(&self, node_runs: Option<bool>) -> bool {
        // Its own statement: the queues' guard ends here, before the question.
        let none_held = lock(&self.send_queues).held.is_empty();
        if none_held || self.sends_held_back_with(node_runs) {
            return false;
        }
        let mut queues = lock(&self.send_queues);
        // Keep watch's pause sets its mark with the queues locked: one that
        // came after the look above holds them still.
        if queues.held.is_empty() || self.client_paused() {
            return false;
        }
        let held = std::mem::take(&mut queues.held);
        // Newest first, each before the rest: the oldest ends up first.
        // All of them are in their queues before any is started, so the
        // oldest is the first to go.
        let mut friends: Vec<String> = Vec::new();
        for (id, peer) in held.into_iter().rev() {
            Self::queue_locked(&mut queues, &id, &peer, true);
            send_note(&peer, &format!("{id} goes again"));
            if !friends.contains(&peer) {
                friends.push(peer);
            }
        }
        for peer in friends {
            let _ = self.start_sends_locked(&mut queues, &peer);
        }
        true
    }

    /// One send, on the worker: the background program first (as a send
    /// starts it), then the CLI's send to a saved friend.
    pub(crate) fn run_send_job(&self, id: &str) {
        let job = {
            let mut book = lock(&self.book);
            let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) else {
                return;
            };
            if p.job != Job::Queued {
                return;
            }
            let waited = p.started.elapsed();
            p.job = Job::Running;
            p.started = Instant::now();
            (
                p.peer.clone(),
                p.body.clone(),
                waited,
                p.attachment.as_ref().map(|meta| meta.handle),
            )
        };
        send_note(
            &job.0,
            &format!("{id} started after {} ms", job.2.as_millis()),
        );
        let began = Instant::now();
        let (outcome, raw) = self.send_now(id, &job.0, &job.1, job.3.as_ref());
        send_note(
            &job.0,
            &format!(
                "{id} ended {} after {} ms",
                outcome_word(&outcome),
                began.elapsed().as_millis()
            ),
        );
        if outcome == Outcome::HeldBack {
            // Nothing was tried: it reads Sending again and waits for the
            // resume or the unlock, kept as not sent meanwhile (hold_send).
            {
                let mut book = lock(&self.book);
                if let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) {
                    p.job = Job::Queued;
                    p.told = false;
                    p.raw.clone_from(&raw);
                }
            }
            self.hold_send(id, &job.0, &raw);
            return;
        }
        {
            let mut book = lock(&self.book);
            if let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) {
                p.job = Job::Done;
                p.told = false;
                p.outcome = Some(outcome);
                p.raw = raw;
                p.finished = Some(Instant::now());
            }
        }
        self.keep_unsent(id);
        self.drop_kept(id);
        self.drop_orphans(Duration::ZERO);
        self.invalidate_history();
        self.invalidate_contacts();
        self.invalidate_outbox();
        // Not while Keep watch's pause holds this engine: its read of the
        // history could hold the history's lock when iOS suspends the app
        // (the first beat after the resume reads what changed). A pause
        // that comes just after this look waits for this send's end: the
        // look waits for no lock long (the next beat looks again).
        if !self.client_paused() {
            let _ = raven_core::paths::with_lock_deadline(Instant::now() + SHORT_LOCK_WAIT, || {
                self.refresh(Duration::ZERO)
            });
        }
    }

    /// Keeps the send `id`, from the moment it is taken
    /// ([`Self::messages_send`]) and while it waits unsent, as a not-sent
    /// row of the history (`record_not_sent`, as a message nothing was
    /// written for):
    /// the app's next launch shows it with its text and Send again when the
    /// app is ended before it goes (iOS ends a suspended app at will, and a
    /// send that lives only in this engine's memory goes with it: no row,
    /// no outbox, nothing on the next launch). This run leaves the row out
    /// of the chats while the send
    /// runs: the send ends on it when it writes nothing
    /// ([`Self::keep_unsent`]), and it goes once another row is the send's
    /// ([`Self::drop_kept`]). Nothing for a send that ended, has its row,
    /// writes it now ([`Pending::told`]) or is kept already, and nothing
    /// while the profile can't be opened.
    pub(crate) fn keep_until_sent(&self, id: &str) {
        let wanted = Pending::unkept;
        let peer = {
            let book = lock(&self.book);
            match book.pendings.iter().find(|p| p.id == id) {
                Some(p) if wanted(p) => p.peer.clone(),
                _ => return,
            }
        };
        let dir = match (self.open(), self.data_dir()) {
            (Ok(()), Ok(dir)) => dir.to_path_buf(),
            _ => {
                send_note(&peer, &format!("{id} could not be kept as not sent"));
                return;
            }
        };
        // Named before it is written: no look at the history between the
        // two takes the row for a message of another program.
        let mid = bridge::fresh_row_id();
        let (body, written) = {
            let mut book = lock(&self.book);
            match book.pendings.iter_mut().find(|p| p.id == id) {
                Some(p) if wanted(p) => {
                    p.kept = Some(mid.clone());
                    (p.body.clone(), p.created_ms)
                }
                _ => return,
            }
        };
        let wrote = bridge::record_not_sent_as(&dir, &peer, &body, written, &mid).is_ok();
        // Its keeping row still, or its own row by now (it ended meanwhile
        // with nothing written: `keep_unsent`)?
        let (stands, orphan) = {
            let mut book = lock(&self.book);
            let (keeps, owns) =
                book.pendings
                    .iter()
                    .find(|p| p.id == id)
                    .map_or((false, false), |p| {
                        (
                            p.kept.as_deref() == Some(mid.as_str()),
                            p.bound_mid.as_deref() == Some(mid.as_str()),
                        )
                    });
            if !wrote && (keeps || owns) {
                // No such row: the send is as it was before.
                if let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) {
                    if keeps {
                        p.kept = None;
                    } else {
                        p.bound_mid = None;
                    }
                }
                if owns {
                    book.alias.remove(&mid);
                }
            }
            let orphan = wrote && !keeps && !owns;
            if orphan {
                // From this moment no send takes it and no chat shows it.
                book.gone.insert(mid.to_ascii_lowercase());
            }
            (wrote && (keeps || owns), orphan)
        };
        if stands {
            send_note(&peer, &format!("{id} kept as not sent until it goes"));
        } else if orphan {
            // It ended on a row of its own meanwhile, or its keeping row
            // took the message's id as this one was written: this one goes,
            // later where the history's lock or the pause's budget does not
            // let it go now (it would show as Not sent beside the message).
            if !delete_row(&dir, &peer, &mid) {
                lock(&self.book).orphans.push((peer.clone(), mid.clone()));
                send_note(&peer, &format!("{id} leaves a row that goes later"));
            }
        } else {
            send_note(&peer, &format!("{id} could not be kept as not sent"));
        }
        self.invalidate_history();
    }

    /// Every send of this run that has not ended and has no row of its own
    /// is kept until it goes ([`Self::keep_until_sent`]): `node.pause`, after
    /// which iOS may suspend the app at once and end it later (a send whose
    /// turn comes during the pause is kept when it is held back).
    #[cfg_attr(not(feature = "embedded-node"), allow(dead_code))]
    pub(crate) fn keep_unfinished_sends(&self) {
        self.keep_unfinished_sends_before(None);
    }

    /// [`Self::keep_unfinished_sends`] until `until` (Keep watch's pause
    /// keeps to its budget): a send not kept by then stays as it is (each
    /// was kept at its intake already, where its history could be written).
    /// No lock is waited for past `until` either: a history lock held
    /// elsewhere (the tunnel's node writes the same history) fails the keep
    /// at that moment instead of after its own 10 s, so iOS never suspends
    /// the app while it waits for one (0xdead10cc). It stops at `over`
    /// too, asked before each send: a resume came, or a newer pause (which
    /// keeps what is left within its own budget).
    pub(crate) fn keep_unfinished_sends_until(&self, until: Instant, over: &dyn Fn() -> bool) {
        self.keep_unfinished_sends_before(Some((until, over)));
    }

    fn keep_unfinished_sends_before(&self, until: Option<(Instant, &dyn Fn() -> bool)>) {
        let ids: Vec<String> = lock(&self.book)
            .pendings
            .iter()
            .filter(|p| p.unkept())
            .map(|p| p.id.clone())
            .collect();
        for id in ids {
            match until {
                Some((until, over)) if Instant::now() >= until || over() => return,
                Some((until, _)) => {
                    raven_core::paths::with_lock_deadline(until, || self.keep_until_sent(&id));
                }
                None => self.keep_until_sent(&id),
            }
        }
    }

    /// The send `id` is about to write its stage and its own history row
    /// under the message id `mid` (hex; told on the send's thread, which
    /// holds the outbound stage lock and no history lock): the row that
    /// kept it as not sent takes that id, where it stands, so that the send
    /// writes over the same row and the history holds the message once
    /// wherever the app ends. The book changes first: no look at the
    /// history between the two shows the row as another program's message.
    /// A send that is not kept writes its row as it is, and nothing keeps
    /// it beside that row until this try ends ([`Pending::told`]: the
    /// watcher's beat after a resume keeps what the pause left). Nothing
    /// for a send that has its row.
    fn own_row_named(&self, id: &str, mid: &str) {
        let mid = mid.to_ascii_lowercase();
        let (peer, kept) = {
            let mut book = lock(&self.book);
            let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) else {
                return;
            };
            if p.bound_mid.is_some() {
                return;
            }
            let Some(kept) = p.kept.take() else {
                p.told = true;
                return;
            };
            p.kept_before = Some(kept.clone());
            p.bound_mid = Some(mid.clone());
            let peer = p.peer.clone();
            let attachment = p.attachment.as_ref().map(|meta| meta.handle);
            book.alias.insert(mid.clone(), id.to_owned());
            // A photo's send: its attachment's row learns the message's id
            // at the next look (attachments.rs).
            if let Some(handle) = attachment {
                book.att.message_named(handle, &mid);
            }
            (peer, kept)
        };
        let renamed = match self.data_dir() {
            Ok(dir) => bridge::rename_not_sent(dir, &peer, &kept, &mid),
            Err(e) => Err(e.detail),
        };
        if !matches!(renamed, Ok(true)) {
            // No row took the id: the send's own row is found as any row
            // (`bind`), and a keeping row that is still there goes when the
            // send ends on its own (`drop_kept`).
            let kept_id = kept.to_ascii_lowercase();
            let mut book = lock(&self.book);
            book.alias.remove(&mid);
            let mut for_nothing = false;
            if let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) {
                p.bound_mid = None;
                p.kept_before = None;
                if renamed.is_err() {
                    p.kept = Some(kept);
                } else {
                    for_nothing = true;
                    p.told = true;
                }
            }
            if for_nothing {
                // No such row now: one whose writing is under way (the
                // pause's keep step) is written for nothing, and no send
                // takes it ([`MessageBook::gone`]); none is written again
                // beside the send's own row ([`Pending::told`]).
                book.gone.insert(kept_id);
            }
            drop(book);
            send_note(&peer, &format!("{id} writes a row of its own"));
        }
        self.invalidate_history();
    }

    /// After Keep watch's resume: the sends of this run its pause's last
    /// moments left on this computer's memory only (taken in or ended
    /// unsent when no history write could start any more:
    /// [`Self::within_pause`]) are kept now, as at their intake
    /// ([`Self::keep_until_sent`]) and at their end ([`Self::keep_unsent`]),
    /// each with at most [`SHORT_LOCK_WAIT`] for the history's lock (the
    /// watcher's beat runs this, and a new pause waits for the beat); none
    /// once a new pause holds the engine. `true`: something is left for
    /// the next beat.
    pub(crate) fn keep_what_the_pause_left(&self) -> bool {
        let left = |book: &MessageBook| -> (Vec<String>, Vec<String>) {
            let unbound = book.pendings.iter().filter(|p| p.bound_mid.is_none());
            let waiting = unbound
                .clone()
                .filter(|p| p.unkept())
                .map(|p| p.id.clone())
                .collect();
            let ended = unbound
                .filter(|p| {
                    p.job == Job::Done && p.outcome.as_ref().is_some_and(Outcome::wrote_nothing)
                })
                .map(|p| p.id.clone())
                .collect();
            (waiting, ended)
        };
        let (waiting, ended) = left(&lock(&self.book));
        let short = |keep: &dyn Fn()| {
            raven_core::paths::with_lock_deadline(Instant::now() + SHORT_LOCK_WAIT, keep);
        };
        for id in &waiting {
            if self.client_paused() {
                return true;
            }
            short(&|| self.keep_until_sent(id));
        }
        for id in &ended {
            if self.client_paused() {
                return true;
            }
            short(&|| self.keep_unsent(id));
        }
        let (waiting, ended) = left(&lock(&self.book));
        !(waiting.is_empty() && ended.is_empty())
    }

    /// The send `id` ended on a row of its own: the row that kept it while
    /// it waited goes (one bubble for the text, in this run and the next).
    fn drop_kept(&self, id: &str) {
        let (peer, mid) = {
            let mut book = lock(&self.book);
            let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) else {
                return;
            };
            if p.job != Job::Done {
                return;
            }
            let Some(mid) = p.kept.take() else {
                return;
            };
            let peer = p.peer.clone();
            book.gone.insert(mid.to_ascii_lowercase());
            (peer, mid)
        };
        // A short wait for the history's lock: a row that cannot go now
        // goes later (the friend's next send waits for this one's end).
        let went = self.data_dir().is_ok_and(|dir| {
            self.within_pause(|| {
                raven_core::paths::with_lock_deadline(Instant::now() + SHORT_LOCK_WAIT, || {
                    delete_row(dir, &peer, &mid)
                })
            })
            .unwrap_or(false)
        });
        if !went {
            lock(&self.book).orphans.push((peer, mid));
        }
        self.invalidate_history();
    }

    /// Runs `f`, a short read or write of the profile's history on a thread
    /// of this engine, as Keep watch's pause allows
    /// ([`crate::node::pause_deadline`]): its lock waits end
    /// [`PAUSE_WRITE_MARGIN`] before the pause's budget does, no lock is
    /// taken after that moment (one asked for later is refused, even a free
    /// one, also after a wait inside the engine), and past it `f` does not
    /// run at all: a lock taken then could still be held when the pause
    /// answers, and iOS may suspend the app then (0xdead10cc). `None`: it
    /// did not run.
    fn within_pause<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        let Some(until) = crate::node::pause_deadline(self) else {
            return Some(f());
        };
        let last = until.checked_sub(PAUSE_WRITE_MARGIN)?;
        if Instant::now() >= last {
            return None;
        }
        Some(raven_core::paths::with_lock_deadline(last, || {
            raven_core::paths::with_no_lock_after(last, f)
        }))
    }

    /// The rows of yours written for nothing that could not go at once
    /// ([`MessageBook::orphans`]) go now, with at most `wait` for the
    /// history's lock (none at a send's end, where the friend's next send
    /// waits, nor at the watcher's beat, which Keep watch's pause waits
    /// for: one try each time); they stay for the next time when they
    /// still cannot, hidden all along ([`MessageBook::gone`]). Nothing
    /// while a pause holds the engine.
    pub(crate) fn drop_orphans(&self, wait: Duration) {
        if crate::node::paused_here(self) {
            return;
        }
        let orphans = std::mem::take(&mut lock(&self.book).orphans);
        if orphans.is_empty() {
            return;
        }
        let keys: HashSet<(String, String)> = orphans
            .iter()
            .map(|(peer, mid)| (peer.to_ascii_lowercase(), mid.to_ascii_lowercase()))
            .collect();
        let went = self.data_dir().is_ok_and(|dir| {
            raven_core::paths::with_lock_deadline(Instant::now() + wait, || {
                raven_core::chat_history::ChatHistory::delete_outbound_rows(dir, &keys).is_ok()
            })
        });
        if went {
            self.invalidate_history();
        } else {
            lock(&self.book).orphans.extend(orphans);
        }
    }

    /// A send of this run that queued and wrote nothing (not sent, the
    /// background program unavailable, stopped before it ran) stays in the
    /// chat after the app starts again (E1: "Not sent: meet first" was
    /// gone): the history keeps it as `failed` (`record_not_sent`, as a
    /// message raven-node gave up on), and the send is bound to that row, so
    /// it keeps its own words in this run. Nothing while the profile can't be
    /// opened (an erase or a key change is unfinished), and nothing more when
    /// the row can't be written (the send then stays this run's only).
    fn keep_unsent(&self, id: &str) {
        let (peer, body, written) = {
            let book = lock(&self.book);
            let Some(p) = book.pendings.iter().find(|p| p.id == id) else {
                return;
            };
            if p.bound_mid.is_some() || !p.outcome.as_ref().is_some_and(Outcome::wrote_nothing) {
                return;
            }
            (p.peer.clone(), p.body.clone(), p.created_ms)
        };
        // Kept while it waited: that row is its own now.
        {
            let mut book = lock(&self.book);
            let kept = book.pendings.iter_mut().find(|p| p.id == id).and_then(|p| {
                let mid = p.kept.take()?;
                p.bound_mid = Some(mid.clone());
                Some(mid)
            });
            if let Some(mid) = kept {
                book.alias.insert(mid, id.to_owned());
                drop(book);
                self.invalidate_history();
                return;
            }
        }
        // Within Keep watch's pause: no lock waited for past its budget, and
        // nothing written once it is nearly spent (the send then stays this
        // run's only, as when the row can't be written).
        let recorded = self.within_pause(|| {
            self.open().ok()?;
            let dir = self.data_dir().ok()?;
            bridge::record_not_sent(dir, &peer, &body, written).ok()
        });
        let Some(Some(mid)) = recorded else {
            return;
        };
        {
            let mut book = lock(&self.book);
            if let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) {
                p.bound_mid = Some(mid.clone());
            }
            book.alias.insert(mid, id.to_owned());
        }
        self.invalidate_history();
    }

    /// One send, now. `attachment`: a photo's send carries the offer of that
    /// attachment in place of `body` (its stored form).
    fn send_now(
        &self,
        id: &str,
        peer: &str,
        body: &str,
        attachment: Option<&raven_core::attachment::link::Handle>,
    ) -> (Outcome, String) {
        // Keep watch's pause (the app in the background): held back before
        // anything of the profile is read (its files may be locked by
        // nothing of this app now).
        if self.client_paused() {
            return (
                Outcome::HeldBack,
                crate::node::CLIENT_PAUSED_TEXT.to_owned(),
            );
        }
        // The profile as an operation opens it: refused while an erase or a
        // key change is unfinished (profile.rs).
        if let Err(e) = self.open() {
            return (Outcome::NotSent { meet_first: false }, e.detail);
        }
        let identity = match self.identity() {
            Ok(id) => id,
            // Lock v2 came after the send was asked for: it waits for the
            // unlock.
            Err(e) if e.code == code::PROFILE_LOCKED && self.locked() => {
                return (Outcome::HeldBack, e.detail)
            }
            Err(e) => return (Outcome::NotSent { meet_first: false }, e.detail),
        };
        let dir = match self.data_dir() {
            Ok(dir) => dir.to_path_buf(),
            Err(e) => return (Outcome::NotSent { meet_first: false }, e.detail),
        };
        if let Err(why) = self.ensure_node_for_send() {
            if explain::held_back(&why) {
                return (Outcome::HeldBack, why);
            }
            return (Outcome::NodeUnavailable, why);
        }
        // The row that keeps it takes the message's id just before the send
        // writes under it: one row for the message, wherever the app ends.
        let own_id: bridge::OwnIdNote = {
            let me = self.me.clone();
            let id = id.to_owned();
            Box::new(move |mid: &[u8; 16]| {
                if let Some(inner) = me.upgrade() {
                    inner.own_row_named(&id, &hex::encode(mid));
                }
            })
        };
        // A photo's send: the offer is made again from the attachment's row
        // now (it holds the attachment's key; the send kept only the stored
        // form), and is let go when the send ends. No row, or a send that
        // was stopped: nothing goes (attachments.rs).
        let offer = match attachment {
            Some(handle) => match self.offer_to_send(handle, peer) {
                Ok(offer) => Some(offer),
                Err(why) => return (Outcome::NotSent { meet_first: false }, why),
            },
            None => None,
        };
        let sent = match &offer {
            Some(offer) => {
                // The link that carries the offer takes the photo's bytes
                // along right behind its answer (raven-node, by the row).
                if let Some(handle) = attachment {
                    raven_core::attachment::flow::offer_going(&dir, handle, now_ms());
                }
                bridge::send_offer_to_contact_noting(&dir, &identity, peer, offer, own_id)
            }
            None => bridge::send_to_contact_noting(&dir, &identity, peer, body, own_id),
        };
        match sent {
            Ok(done) => {
                {
                    let _guard = lock(&self.contacts_lock);
                    if let Some(dial) = &done.save_lan {
                        let _ = bridge::save_learned_lan(&dir, peer, dial);
                    }
                    if let Some(peer_id) = &done.save_p2p {
                        let _ = bridge::save_learned_p2p(&dir, peer, peer_id);
                    }
                }
                if done.carrier == Carrier::Lan {
                    lock(&self.book)
                        .lan_used
                        .insert(peer.to_ascii_lowercase(), (done.dial.clone(), now_ms()));
                }
                let path = match done.carrier {
                    Carrier::Lan => path_words("lan"),
                    Carrier::Internet => path_words("internet"),
                    Carrier::P2p => self.last_path(peer).unwrap_or_else(|| path_words("p2p")),
                    Carrier::Nearby => path_words("nearby"),
                    Carrier::Onion => path_words("onion"),
                };
                (
                    Outcome::Delivered { path },
                    format!("delivered with a signed receipt over {}", done.dial),
                )
            }
            // The node was paused or locked on the way (nothing staged).
            Err(text) if explain::held_back(&text) => (Outcome::HeldBack, text),
            Err(text) => {
                let outcome = match explain::explain_send(&text, "").0 {
                    OutcomeKind::Waiting { background } => Outcome::Waiting {
                        background,
                        connect: explain::never_reached(&text),
                    },
                    OutcomeKind::Sent => Outcome::Sent,
                    OutcomeKind::NotSent => Outcome::NotSent {
                        meet_first: explain::needs_meeting(&text),
                    },
                };
                (outcome, text)
            }
        }
    }

    /// How the last delivery to `peer` travelled, as raven-node's Status says.
    fn last_path(&self, peer: &str) -> Option<PathLabel> {
        let dir = self.data_dir().ok()?;
        let probe = crate::node::probe(dir);
        probe
            .last_paths
            .iter()
            .find(|p| p.peer_pub_hex.eq_ignore_ascii_case(peer))
            .and_then(|p| path_label(&p.carrier, &p.path, &probe.relay_paths))
    }

    pub(crate) fn messages_retry(&self, args: &Args) -> OpResult {
        let id = args.str("id")?;
        self.identity()?;
        let (_, mut view) = self.find_view(id)?;
        if view.incoming {
            return Ok(json!({"message": view.json(), "changed": false}));
        }
        // A photo of yours goes again only while its sealed bytes are still
        // on this device (it is never sent again as its caption), and one
        // whose sending was stopped is taken up again (attachments.rs).
        let attachment = self.attachment_to_retry(&view)?;
        let resumed = attachment.as_ref().is_some_and(|(_, resumed)| *resumed);
        if resumed {
            view = self.find_view(id)?.1;
        }
        // Never written by this session's send: the same message goes again.
        let unbound_unwritten = view.mid.is_none()
            && view
                .pending
                .as_ref()
                .and_then(|p| p.outcome.as_ref())
                .is_some_and(Outcome::never_written);
        match view.state {
            State::Delivered | State::Sending | State::Sent => {
                Ok(json!({"message": view.json(), "changed": resumed}))
            }
            _ if unbound_unwritten => {
                {
                    let mut book = lock(&self.book);
                    if let Some(p) = book.pendings.iter_mut().find(|p| p.id == view.id) {
                        p.job = Job::Queued;
                        p.told = false;
                        p.outcome = None;
                        p.raw.clear();
                        p.finished = None;
                        p.started = Instant::now();
                    }
                }
                self.emit(
                    "send_started",
                    json!({"id": view.id, "address": view.address}),
                );
                self.enqueue_send(&view.id, &view.peer)?;
                let (_, again) = self.find_view(&view.id)?;
                Ok(json!({"message": again.json(), "changed": true}))
            }
            State::Waiting => {
                let mid = view
                    .mid
                    .clone()
                    .ok_or_else(|| ApiError::internal("a waiting message has no id"))?;
                self.ensure_node_for_send().map_err(|why| {
                    let plain = explain::explain_node_start(&why);
                    ApiError::new(
                        code::NODE_NOT_RUNNING,
                        format!("{} {}", plain.headline, plain.next)
                            .trim()
                            .to_owned(),
                        why,
                    )
                })?;
                let dir = self.data_dir()?;
                // The CLI's `outbox retry` finds the message in raven-node's
                // list first; a message its worker has not listed yet is
                // tried by asking for the friend's waiting messages at once.
                if let Err(why) = bridge::outbox_retry(dir, &mid) {
                    if !bridge::outbox_retry_kick(dir, &view.peer) {
                        return Err(ApiError::new(
                            code::NODE_NOT_RUNNING,
                            "Raven's background program isn't retrying messages right now. \
                             Start it from Network, then try again.",
                            why,
                        ));
                    }
                }
                self.emit(
                    "send_started",
                    json!({"id": view.id, "address": view.address}),
                );
                Ok(json!({"message": view.json(), "changed": true}))
            }
            // It ended (failed, time ran out, or not sent): the same text goes
            // again as a new message. It may arrive twice when the first one
            // was written to the friend's computer.
            _ => {
                let may_arrive_twice = view.may_arrive_twice();
                let mut sent = match &attachment {
                    // A photo: a new message carries the same attachment,
                    // its offer made again from its row (attachments.rs).
                    Some((meta, _)) => self.attachment_sent_again(&view, meta)?,
                    None => {
                        let mut send_args = Map::new();
                        send_args.insert("address".into(), view.address.clone().into());
                        send_args.insert("text".into(), view.text.clone().into());
                        self.messages_send(&Args(&send_args))?
                    }
                };
                lock(&self.book).replaced.insert(view.id.clone());
                // Left out after a restart too, and in the terminal app: one
                // bubble for the text (E1).
                let _ = self.hide(&view);
                sent["changed"] = true.into();
                sent["replaces"] = view.id.clone().into();
                sent["may_arrive_twice"] = may_arrive_twice.into();
                Ok(sent)
            }
        }
    }

    pub(crate) fn messages_stop(&self, args: &Args) -> OpResult {
        let id = args.str("id")?;
        self.identity()?;
        let (_, view) = self.find_view(id)?;
        let queued_job = view.pending.as_ref().is_some_and(|p| p.job == Job::Queued);
        if queued_job {
            {
                let mut book = lock(&self.book);
                if let Some(p) = book.pendings.iter_mut().find(|p| p.id == view.id) {
                    if p.job == Job::Queued {
                        p.job = Job::Done;
                        p.outcome = Some(Outcome::Stopped);
                        p.raw = "stopped before it was sent".into();
                        p.finished = Some(Instant::now());
                    }
                }
            }
            self.keep_unsent(&view.id);
            let _ = self.refresh(Duration::ZERO);
            let (_, after) = self.find_view(&view.id)?;
            return Ok(
                json!({"message": after.json(), "changed": true, "may_have_arrived": false}),
            );
        }
        // raven-node's store holds it (its worker may not list it yet): the
        // CLI's cancel finds it there.
        let cancellable = matches!(view.state, State::Waiting | State::Sent) && view.mid.is_some();
        if !cancellable {
            return Ok(json!({"message": view.json(), "changed": false}));
        }
        let mid = view.mid.clone().unwrap_or_default();
        let may_have_arrived = view.stop_may_have_arrived();
        let dir = self.data_dir()?;
        bridge::outbox_cancel(dir, &mid).map_err(|why| {
            ApiError::new(
                code::INTERNAL,
                "Raven couldn't stop trying this message. Open Details.",
                why,
            )
        })?;
        self.invalidate_history();
        self.invalidate_outbox();
        let (_, after) = self.find_view(&view.id)?;
        Ok(json!({"message": after.json(), "changed": true, "may_have_arrived": may_have_arrived}))
    }

    /// `messages.delete {id}`: takes an ended message of yours (not sent,
    /// failed, time ran out) out of the chat for good: a send of this run is
    /// forgotten, and a message Raven's history keeps is left out of every
    /// chat the desktop apps show (`desktop_hidden.json`; its history row
    /// goes when the chat-keeping time ends). Anything else is refused:
    /// stop a waiting message first.
    pub(crate) fn messages_delete(&self, args: &Args) -> OpResult {
        let id = args.str("id")?;
        self.identity()?;
        let (snap, view) = self.find_view(id)?;
        let ended = matches!(
            view.state,
            State::Failed | State::TimeRanOut | State::NotSentMeetFirst
        );
        if view.incoming || !ended {
            return Err(ApiError::new(
                code::BAD_REQUEST,
                "Only a message that wasn't sent can be deleted. Stop a waiting message first.",
                format!(
                    "message {} is {}",
                    safety::line(&view.id),
                    view.state.as_str()
                ),
            ));
        }
        // Its photo goes with it, at once: the attachment's row first (the
        // key goes with it), then the sealed bytes (attachments.rs).
        self.forget_attachment(&view, &snap.views).map_err(|why| {
            ApiError::new(
                code::INTERNAL,
                "Raven could not delete this photo. Try again.",
                why,
            )
        })?;
        // A send of this run that has no history row is forgotten; one
        // with a row keeps its binding (so the row is not taken for another
        // program's message) and is left out as hidden.
        lock(&self.book)
            .pendings
            .retain(|p| p.id != view.id || p.bound_mid.is_some());
        self.hide(&view).map_err(|why| {
            ApiError::new(code::INTERNAL, "Raven couldn't delete this message.", why)
        })?;
        Ok(json!({"id": view.id, "deleted": true}))
    }

    /// Leaves `view` out of every chat for good: in this run, and once it
    /// has a history row in the next runs and in the terminal app too
    /// (`desktop_hidden.json`, which ash's tui/hidden.rs reads).
    fn hide(&self, view: &View) -> Result<(), String> {
        let dir = self.data_dir().map_err(|e| e.detail)?.to_path_buf();
        let mut book = lock(&self.book);
        let mut hidden: Vec<String> = crate::settings::load_hidden(&dir);
        let mut add = |x: &str| {
            if !hidden.iter().any(|h| h == x) {
                hidden.push(x.to_owned());
            }
        };
        add(&view.id);
        if let Some(mid) = &view.mid {
            add(mid);
        }
        if view.mid.is_some() {
            crate::settings::save_hidden(&dir, &hidden)?;
        }
        book.hidden = Some(hidden.into_iter().collect());
        Ok(())
    }

    pub(crate) fn messages_details(&self, args: &Args) -> OpResult {
        let id = args.str("id")?;
        self.identity()?;
        let (snap, view) = self.find_view(id)?;
        let name = snap
            .contacts
            .iter()
            .find(|c| c.pub_hex.eq_ignore_ascii_case(&view.peer))
            .map(|c| safety::line(&c.label))
            .unwrap_or_default();
        let retrying = snap.outbox.answered && snap.outbox.worker_running;
        let (status, why, action) = details_text(&view, &name, retrying, now_ms());
        let (detail, technical) = detail_texts(&view, &snap.outbox);
        Ok(json!({
            "message": view.json(),
            "status_text": status,
            "why_text": why,
            "action_text": action,
            "detail": detail,
            "technical": technical,
        }))
    }
}

/// `messages.details`' `detail` (plain words: the message's stored id, the
/// way it went, tries, what the last send said) and `technical` (the
/// developer fields, shown only under "Technical details").
fn detail_texts(view: &View, outbox: &OutboxSnap) -> (String, String) {
    let mut plain = Vec::new();
    match &view.mid {
        Some(mid) => plain.push(format!("Message ID: {mid}")),
        None if !view.incoming => plain.push("Message ID: none yet (not stored)".to_owned()),
        None => {}
    }
    if let Some(path) = view.path.as_ref().filter(|p| !p.text.is_empty()) {
        plain.push(format!("Way: {}", path.text));
    }
    if let Some(n) = view.attempts.filter(|n| *n > 0) {
        plain.push(format!("Tries so far: {n}"));
    }
    if let Some(p) = view.pending.as_ref().filter(|p| !p.raw.is_empty()) {
        plain.push(format!("Last try: {}", p.raw));
    }
    let mut detail = vec![format!("id={}", view.id)];
    if let Some(mid) = &view.mid {
        detail.push(format!("mid={mid}"));
    }
    detail.push(format!("state={}", view.state.as_str()));
    if let Some(h) = &view.history {
        detail.push(format!("history={}", if h.is_empty() { "-" } else { h }));
    }
    if let Some(item) = &view.outbox {
        detail.push(format!(
            "outbox={} attempts={} carrier={} last_error={} expires_at_ms={}",
            item.state,
            item.attempts,
            if item.carrier.is_empty() {
                "-"
            } else {
                &item.carrier
            },
            if item.last_error_code.is_empty() {
                "-"
            } else {
                &item.last_error_code
            },
            item.expires_at_ms
        ));
    }
    if view.outbox.is_none() && !view.incoming {
        detail.push(format!(
            "outbox: {}",
            if !outbox.answered {
                "no answer from raven-node".to_owned()
            } else {
                format!(
                    "not listed ({} listed, worker {})",
                    outbox.items.len(),
                    if outbox.worker_running {
                        "running"
                    } else {
                        "stopped"
                    }
                )
            }
        ));
    }
    if let Some(p) = &view.pending {
        if !p.raw.is_empty() {
            detail.push(format!("send: {}", p.raw));
        }
    }
    (
        safety::hide_codes(&plain.join("\n"), &[]),
        safety::hide_codes(&detail.join("\n"), &[]),
    )
}

/// What a message may not be (the CLI's checks, before anything is sent).
fn check_text(text: &str) -> Result<(), ApiError> {
    if text.trim().is_empty() {
        return Err(ApiError::new(
            code::BAD_REQUEST,
            "Type a message first.",
            "the message is empty",
        ));
    }
    let max = raven_core::lan_noise::MAX_LAN_ENDPOINT_TEXT;
    if text.len() > max {
        return Err(ApiError::of(
            code::MESSAGE_TOO_LONG,
            format!("{} bytes; at most {max}", text.len()),
        ));
    }
    if let Some(problem) = bridge::message_problem(text) {
        return Err(ApiError::new(
            code::BAD_REQUEST,
            "This message has characters Raven can't send. Remove them, then send it again.",
            problem,
        ));
    }
    if !raven_core::app_channel::chat_text_allowed(text) {
        return Err(ApiError::new(
            code::BAD_REQUEST,
            "Messages can't start with RVNAPP/, RVNGRP/ or RVNATT/. Change how it starts.",
            "reserved prefix",
        ));
    }
    Ok(())
}

/// The status, why and what-to-do lines of `messages.details`.
fn details_text(view: &View, name: &str, retrying: bool, now_ms: u64) -> (String, String, String) {
    let who = if name.is_empty() { "" } else { name };
    if view.incoming {
        return (
            explain::fill("Received from {who}.", who),
            String::new(),
            String::new(),
        );
    }
    let outcome = view.pending.as_ref().and_then(|p| p.outcome.as_ref());
    let raw = view.pending.as_ref().map(|p| p.raw.as_str()).unwrap_or("");
    let held_code = view
        .outbox
        .as_ref()
        .map(|i| i.last_error_code.as_str())
        .filter(|c| !c.is_empty());
    let plain = match (outcome, held_code) {
        (_, Some(code)) => Some(explain::explain_outbox_code(code, who)),
        (Some(Outcome::NodeUnavailable), _) => Some(explain::explain_node_unavailable(raw)),
        (Some(Outcome::Delivered { .. }), _) | (None, None) => None,
        (Some(Outcome::Stopped), _) => None,
        (Some(_), _) if !raw.is_empty() => Some(explain::explain_send(raw, who).1),
        _ => None,
    };
    let (why, action) = plain.map_or((String::new(), String::new()), |p| (p.headline, p.next));
    let status = match view.state {
        State::Sending => "Sending\u{2026}".to_owned(),
        State::Sent => explain::fill(
            "Sent, not confirmed yet. It left this computer, but {whose} Raven hasn't confirmed it.",
            who,
        ),
        State::Delivered => match view.late_delivery() {
            // A late delivery says when it came (E1).
            Some(at) => explain::fill(
                &format!(
                    "Delivered {}. {{whose}} Raven confirmed it with a signed receipt.",
                    bridge::ended_text(at, now_ms)
                ),
                who,
            ),
            None => explain::fill(
                "Delivered. {whose} Raven confirmed it with a signed receipt.",
                who,
            ),
        },
        State::Waiting => {
            let until = view
                .until_ms
                .map(|u| format!(" until {}", deadline_words(u, now_ms)))
                .unwrap_or_default();
            let who_part = explain::fill("Waiting for {who}", who);
            if retrying {
                format!("{who_part}{until}. Raven keeps trying in the background.")
            } else {
                format!(
                    "{who_part}{until}. Nothing retries it while Raven's background program is \
                     stopped."
                )
            }
        }
        State::TimeRanOut => "Time ran out: Raven stopped trying.".to_owned(),
        State::NotSentMeetFirst => explain::fill(
            "Not sent: {who} isn't reachable. A first message needs you both online: Raven has \
             no secure connection with {who} yet, and {whose} computer couldn't be reached to set \
             one up.",
            who,
        ),
        State::Failed => "Not delivered.".to_owned(),
    };
    let action = if action.is_empty() {
        match view.state {
            State::Sent => "Wait. Don't send it again.".to_owned(),
            State::Waiting => "Try now, or stop trying.".to_owned(),
            State::TimeRanOut | State::Failed => "Send it again if it still matters.".to_owned(),
            State::NotSentMeetFirst => {
                explain::fill("Send it when you and {who} are on the same network.", who)
            }
            _ => String::new(),
        }
    } else {
        action
    };
    (status, why, action)
}

/// When a waiting message runs out of time, in words that read after "until"
/// (the terminal app's bridge.rs `deadline_text`: relative, no time zone).
pub(crate) fn deadline_words(expires_at_ms: u64, now_ms: u64) -> String {
    let minutes = expires_at_ms.saturating_sub(now_ms) / 60_000;
    let span = match minutes {
        0 => "less than a minute".to_owned(),
        1 => "about a minute".to_owned(),
        2..=119 => format!("about {minutes} minutes"),
        _ => format!("about {} hours", (minutes + 30) / 60),
    };
    format!("{span} from now")
}

/// One line about a send in the node's log, in counts and words only (D1 b,
/// Tor messaging audit 2026-11: an iPhone keeps no other trace of a send,
/// and the W4v-f-1 live test could not tell where one stopped): the friend
/// is named by the tag the node's log gives it, never by its key or
/// address, and never with the text. Only where the node runs in this
/// process (the iPhone app), or where this engine is the client of the
/// tunnel's node (Keep watch: the line goes into the profile's service log
/// as the app's, `node::client_send_note`); elsewhere raven-node keeps its
/// own log.
pub(crate) fn send_note(peer_hex: &str, line: &str) {
    #[cfg(feature = "embedded-node")]
    {
        let embedded = crate::node::embedded_mode();
        if embedded || crate::node::node_elsewhere() {
            let key = hex::decode(peer_hex.trim())
                .ok()
                .and_then(|k| <[u8; 32]>::try_from(k).ok());
            if let Some(key) = key {
                let line = format!("engine: {line}");
                if embedded {
                    raven_node::embedded::send_note(&key, &line);
                } else {
                    crate::node::client_send_note(&key, &line);
                }
            }
        }
    }
    #[cfg(not(feature = "embedded-node"))]
    let _ = (peer_hex, line);
}

/// How a send ended, in one word for [`send_note`].
fn outcome_word(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Delivered { .. } => "delivered",
        Outcome::Waiting { .. } => "waiting",
        Outcome::Sent => "sent",
        Outcome::NotSent { meet_first: true } => "not_sent_meet_first",
        Outcome::NotSent { .. } => "not_sent",
        Outcome::NodeUnavailable => "node_unavailable",
        Outcome::Stopped => "stopped",
        Outcome::HeldBack => "held_back",
    }
}

/// Takes the row `mid` of yours to `peer` out of the history: whether it
/// went (or was not there). A row that stays shows as not sent.
fn delete_row(dir: &std::path::Path, peer: &str, mid: &str) -> bool {
    let key = (peer.to_ascii_lowercase(), mid.to_ascii_lowercase());
    raven_core::chat_history::ChatHistory::delete_outbound_rows(dir, &HashSet::from([key])).is_ok()
}

/// How long a short history write at a send's end or at the watcher's beat
/// waits for the history's lock: a keeping row's delete ([`Inner::drop_kept`];
/// the friend's next send waits for it, and a row that cannot go then goes
/// at a later beat, hidden meanwhile) and the keeps of what a pause left
/// ([`Inner::keep_what_the_pause_left`]; tried again at the next beat).
const SHORT_LOCK_WAIT: Duration = Duration::from_millis(500);

/// What a write of an engine thread leaves of Keep watch's pause's budget
/// ([`Inner::within_pause`]): a history write (load, change, save) takes
/// far less on an iPhone.
const PAUSE_WRITE_MARGIN: Duration = Duration::from_millis(500);

/// Sends to one friend that may be on their way at once: as many batches
/// as raven-node carries on one kept Tor link at once (its
/// `onion/warm.rs` `PIPELINE_DEPTH`).
pub(crate) const SENDS_ON_THEIR_WAY: usize = 3;

/// The sends waiting for each friend (its key, lowercase), in the order
/// they were asked for, and those that run.
#[derive(Debug, Default)]
pub(crate) struct SendQueues {
    pub(crate) by_peer: HashMap<String, VecDeque<String>>,
    /// Sends held back ([`Outcome::HeldBack`]) until the node runs and the
    /// profile is open again: (id, friend), in the order they were held.
    pub(crate) held: Vec<(String, String)>,
    /// How many of a friend's sends run now.
    pub(crate) flying: HashMap<String, usize>,
    /// A friend's send that was started last and has not sealed its
    /// message yet (it is not on its way over Tor and has not ended): the
    /// next one waits for it, so the friend's messages keep their order.
    pub(crate) sealing: HashMap<String, String>,
    /// The waiting sends that go alone (a photo's), and the friends whose
    /// running send goes alone.
    pub(crate) alone: HashSet<String>,
    pub(crate) alone_runs: HashSet<String>,
}

/// Whether a friend's next waiting send may start beside the `flying` sends
/// of the friend's that run, each of them on its way over Tor already
/// ([`Inner::start_sends_locked`]): always when none runs; else up to
/// [`SENDS_ON_THEIR_WAY`] at once, and never beside a send that goes alone
/// (`alone`: the waiting one is such a send; `alone_runs`: a running one is).
fn turn_has_come(flying: usize, alone: bool, alone_runs: bool) -> bool {
    flying == 0 || (!alone && !alone_runs && flying < SENDS_ON_THEIR_WAY)
}

/// One send on a thread of its own: the friend's next one is started when
/// this one says that it is on its way over Tor, or when it ends
/// ([`Inner::start_sends_locked`]).
fn send_job(me: std::sync::Weak<Inner>, peer: String, id: String, alone: bool) {
    let Some(inner) = me.upgrade() else {
        return;
    };
    // At work until the send ended and the friend's next one is started.
    let _turn = inner.workers.enter(crate::node::Work::Send);
    {
        let (me, friend, job) = (me.clone(), peer.clone(), id.clone());
        let _on_its_way = bridge::note_on_its_way(Box::new(move |over_tor| {
            if over_tor {
                if let Some(inner) = me.upgrade() {
                    inner.send_on_its_way(&friend, &job);
                }
            }
        }));
        let run =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.run_send_job(&id)));
        if run.is_err() {
            let mut book = lock(&inner.book);
            if let Some(p) = book.pendings.iter_mut().find(|p| p.id == id) {
                if p.job != Job::Done {
                    p.job = Job::Done;
                    p.told = false;
                    p.outcome = Some(Outcome::NotSent { meet_first: false });
                    p.raw = "the send stopped unexpectedly inside Raven".into();
                    p.finished = Some(Instant::now());
                }
            }
        }
    }
    inner.send_ended(&peer, &id, alone);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(state: &str, expires: u64) -> OutboxItem {
        OutboxItem {
            message_id_hex: "ab".into(),
            state: state.into(),
            kind: "message".into(),
            expires_at_ms: expires,
            ..Default::default()
        }
    }

    fn pending(job: Job, outcome: Option<Outcome>) -> Pending {
        Pending {
            id: "pending-1".into(),
            peer: "aa".into(),
            address: "rvn1x".into(),
            body: "hi".into(),
            created_ms: 1,
            started: Instant::now(),
            snapshot: HashSet::new(),
            bound_mid: None,
            job,
            outcome,
            raw: String::new(),
            path: None,
            via: None,
            finished: None,
            kept: None,
            kept_before: None,
            told: false,
            attachment: None,
        }
    }

    fn out_view(id: &str, mid: Option<&str>, state: State, until_ms: Option<u64>) -> View {
        View {
            id: id.into(),
            mid: mid.map(Into::into),
            peer: "aa".into(),
            address: "rvn1x".into(),
            incoming: false,
            text: "hi".into(),
            at_ms: 1,
            state,
            until_ms,
            path: None,
            via_name: None,
            via_friend: false,
            delivered_at_ms: None,
            attempts: None,
            history: None,
            outbox: None,
            pending: None,
            attachment: None,
        }
    }

    /// A friend's next send starts beside those on their way over Tor, as
    /// many as raven-node carries on one kept link, and a photo's send
    /// runs alone: none starts beside it, and it starts beside none.
    #[test]
    fn a_friends_next_send_starts_beside_those_on_their_way_but_a_photo_goes_alone() {
        // None runs: whatever waits goes.
        assert!(turn_has_come(0, false, false));
        assert!(turn_has_come(0, true, false));
        // Texts, up to the link's depth.
        for flying in 1..SENDS_ON_THEIR_WAY {
            assert!(turn_has_come(flying, false, false), "{flying} on their way");
        }
        assert!(!turn_has_come(SENDS_ON_THEIR_WAY, false, false));
        assert!(!turn_has_come(SENDS_ON_THEIR_WAY + 1, false, false));
        // A photo waits until none runs; nothing starts beside a photo.
        assert!(!turn_has_come(1, true, false));
        assert!(!turn_has_come(1, false, true));
        assert!(!turn_has_come(1, true, true));
    }

    /// The queue's count of the sends before a new one names those on their
    /// way too, and a send that goes again is first.
    #[test]
    fn a_new_send_counts_the_friends_sends_before_it_waiting_or_on_their_way() {
        let mut queues = SendQueues::default();
        assert_eq!(
            Inner::queue_locked(&mut queues, "pending-1", "aa", false),
            0
        );
        assert_eq!(
            Inner::queue_locked(&mut queues, "pending-2", "aa", false),
            1
        );
        // Two of the friend's sends run; another friend's count nothing.
        queues.flying.insert("aa".into(), 2);
        queues.flying.insert("bb".into(), 1);
        assert_eq!(
            Inner::queue_locked(&mut queues, "pending-3", "aa", false),
            4
        );
        assert_eq!(
            Inner::queue_locked(&mut queues, "pending-9", "cc", false),
            0
        );
        // One that goes again is taken before those that wait.
        assert_eq!(Inner::queue_locked(&mut queues, "pending-0", "aa", true), 0);
        let order: Vec<&str> = queues.by_peer["aa"].iter().map(String::as_str).collect();
        assert_eq!(order, ["pending-0", "pending-1", "pending-2", "pending-3"]);
    }

    /// E1: a delivered message's Details showed "id=pending-4" and
    /// "outbox: not listed (0 listed, worker running)". The plain text gives
    /// the stored id and plain words; the developer fields go under
    /// Technical details only.
    #[test]
    fn details_are_plain_words_with_the_technical_fields_apart() {
        let mut view = out_view("pending-4", Some("c0ffee12"), State::Delivered, None);
        view.history = Some("delivered".into());
        view.path = Some(path_words("lan"));
        let mut p = pending(
            Job::Done,
            Some(Outcome::Delivered {
                path: path_words("lan"),
            }),
        );
        p.id = "pending-4".into();
        p.raw = "delivered with a signed receipt".into();
        view.pending = Some(p);
        let outbox = OutboxSnap {
            answered: true,
            worker_running: true,
            ..Default::default()
        };
        let (plain, technical) = detail_texts(&view, &outbox);
        assert!(plain.contains("Message ID: c0ffee12"), "{plain}");
        assert!(plain.contains("Way: LAN direct"), "{plain}");
        assert!(
            plain.contains("Last try: delivered with a signed receipt"),
            "{plain}"
        );
        for developer in [
            "pending-4",
            "mid=",
            "state=",
            "history=",
            "outbox",
            "worker",
        ] {
            assert!(!plain.contains(developer), "{developer} in {plain}");
        }
        assert!(technical.contains("id=pending-4"), "{technical}");
        assert!(technical.contains("mid=c0ffee12"), "{technical}");
        assert!(technical.contains("outbox: not listed (0 listed, worker running)"));
        // Never stored: said plainly, no pending id.
        let unsent = out_view("pending-5", None, State::NotSentMeetFirst, None);
        let (plain, _) = detail_texts(&unsent, &outbox);
        assert_eq!(plain, "Message ID: none yet (not stored)");
    }

    /// E1: "Not sent: meet first" told a user nothing; the status says who
    /// isn't reachable and that a first message needs both online.
    #[test]
    fn not_sent_says_both_must_be_online() {
        let view = out_view("pending-1", None, State::NotSentMeetFirst, None);
        let (status, _, action) = details_text(&view, "mac-b", false, 1);
        assert!(
            status.starts_with("Not sent: mac-b isn't reachable."),
            "{status}"
        );
        assert!(
            status.contains("A first message needs you both online"),
            "{status}"
        );
        assert!(!status.contains("meet first"), "{status}");
        assert!(!action.is_empty());
    }

    /// The iPhone app locks "now" (Lock v2) with a send still queued behind
    /// another to the same friend (audit T4): its turn comes while locked.
    /// It is held back, not refused ("Not sent", a failed row): it reads
    /// Sending, nothing is written, and it waits with the held sends for
    /// the unlock, which a lock still in place does not give.
    #[test]
    fn a_send_whose_turn_comes_while_locked_is_held_back() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        inner.hold_locked_for_test();
        lock(&inner.book).pendings.push(pending(Job::Queued, None));
        inner.run_send_job("pending-1");
        {
            let book = lock(&inner.book);
            let p = &book.pendings[0];
            assert_eq!((p.job, &p.outcome), (Job::Queued, &None), "{}", p.raw);
            assert!(p.bound_mid.is_none(), "no failed row");
        }
        let held = lock(&inner.send_queues).held.clone();
        assert_eq!(held, [("pending-1".to_owned(), "aa".to_owned())]);
        assert!(!inner.release_held_sends(), "still locked");
        assert_eq!(lock(&inner.send_queues).held.len(), 1);
    }

    /// `node.pause`, after which iOS may suspend the app at once and end it
    /// later: a send that has not gone yet is kept as a
    /// not-sent row, so the next launch shows it with its text; in this run
    /// the send itself shows, once.
    /// The rows of the history file, as (id, direction, delivery, text).
    fn rows_of(dir: &std::path::Path) -> Vec<(String, String, String, String)> {
        raven_core::chat_history::ChatHistory::load(dir)
            .unwrap()
            .entries
            .into_iter()
            .map(|e| (e.message_id_hex, e.direction, e.delivery, e.body))
            .collect()
    }

    #[test]
    fn a_taken_send_is_one_row_from_the_first_moment_to_the_last() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        let own = "cd".repeat(16);
        lock(&inner.book).pendings.push(Pending {
            peer: peer.clone(),
            ..pending(Job::Queued, None)
        });
        let shown = |rows: &[ChatHistoryEntry]| -> Vec<(String, State)> {
            let mut book = lock(&inner.book);
            views(&mut book, rows, &OutboxSnap::default(), &[], 2)
                .into_iter()
                .map(|v| (v.id, v.state))
                .collect()
        };
        let read = || {
            raven_core::chat_history::ChatHistory::load(dir.path())
                .unwrap()
                .entries
        };
        let sending = [("pending-1".to_owned(), State::Sending)];

        // Taken: a not-sent row keeps it (what a quit now leaves behind).
        inner.keep_until_sent("pending-1");
        let kept = lock(&inner.book).pendings[0].kept.clone().expect("kept");
        assert_eq!(
            rows_of(dir.path()),
            [(kept.clone(), "out".into(), "failed".into(), "hi".into())]
        );
        let before = read();
        assert_eq!(shown(&before), sending);

        // Its turn: the send names its message, the row takes that id.
        lock(&inner.book).pendings[0].job = Job::Running;
        inner.own_row_named("pending-1", &own.to_ascii_uppercase());
        assert_eq!(
            rows_of(dir.path()),
            [(own.clone(), "out".into(), "failed".into(), "hi".into())]
        );
        {
            let book = lock(&inner.book);
            let p = &book.pendings[0];
            assert_eq!(p.kept, None);
            assert_eq!(p.kept_before.as_deref(), Some(kept.as_str()));
            assert_eq!(p.bound_mid.as_deref(), Some(own.as_str()));
        }
        // One bubble that reads Sending, on the new read and on one from
        // before the change (the old id is nobody else's message).
        assert_eq!(shown(&read()), sending);
        assert_eq!(shown(&before), sending);
        assert_eq!(shown(&[]), sending);

        // The send's own write lands on the same row.
        raven_core::persist_lan_chat_history(
            dir.path(),
            "out",
            &[0xab; 32],
            &[0xcd; 16],
            1,
            "queued",
            b"hi",
        )
        .unwrap();
        assert_eq!(
            rows_of(dir.path()),
            [(own.clone(), "out".into(), "queued".into(), "hi".into())]
        );
        {
            let mut book = lock(&inner.book);
            let p = &mut book.pendings[0];
            p.job = Job::Done;
            p.outcome = Some(Outcome::Waiting {
                background: true,
                connect: false,
            });
        }
        inner.keep_unsent("pending-1");
        inner.drop_kept("pending-1");
        assert_eq!(
            rows_of(dir.path()).len(),
            1,
            "nothing more written or taken away"
        );
        assert_eq!(shown(&read()), [("pending-1".to_owned(), State::Waiting)]);
    }

    /// Many sends asked at once (W5-6: of a hundred at once on an iPhone one
    /// was refused when the history's file lock gave up after 10 s): each is
    /// taken in in its turn (`send_intake`), and each has its keeping row,
    /// once.
    #[test]
    fn sends_asked_at_once_are_taken_in_one_at_a_time_and_each_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        let inside = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let asked: Vec<_> = (1..=48)
            .map(|n| {
                let (inner, peer) = (Arc::clone(&inner), peer.clone());
                let (inside, most) = (Arc::clone(&inside), Arc::clone(&most));
                std::thread::spawn(move || {
                    use std::sync::atomic::Ordering::SeqCst;
                    // As `messages_send` takes one in.
                    let intake = lock(&inner.send_intake);
                    most.fetch_max(inside.fetch_add(1, SeqCst) + 1, SeqCst);
                    let id = format!("pending-{n}");
                    lock(&inner.book).pendings.push(Pending {
                        id: id.clone(),
                        peer,
                        body: format!("message {n}"),
                        ..pending(Job::Queued, None)
                    });
                    inner.keep_until_sent(&id);
                    inside.fetch_sub(1, SeqCst);
                    drop(intake);
                })
            })
            .collect();
        for thread in asked {
            thread.join().unwrap();
        }
        assert_eq!(most.load(std::sync::atomic::Ordering::SeqCst), 1);
        let rows = rows_of(dir.path());
        assert_eq!(rows.len(), 48, "{rows:?}");
        let mut texts: Vec<&str> = rows.iter().map(|r| r.3.as_str()).collect();
        texts.sort_unstable();
        texts.dedup();
        assert_eq!(texts.len(), 48, "each message is kept once");
        assert!(lock(&inner.book).pendings.iter().all(|p| p.kept.is_some()));
    }

    #[test]
    fn a_taken_send_that_writes_nothing_ends_on_its_keeping_row() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        lock(&inner.book).pendings.push(Pending {
            peer: "ab".repeat(32),
            ..pending(Job::Queued, None)
        });
        inner.keep_until_sent("pending-1");
        let kept = lock(&inner.book).pendings[0].kept.clone().expect("kept");
        {
            let mut book = lock(&inner.book);
            let p = &mut book.pendings[0];
            p.job = Job::Done;
            p.outcome = Some(Outcome::NotSent { meet_first: false });
        }
        inner.keep_unsent("pending-1");
        inner.drop_kept("pending-1");
        assert_eq!(
            rows_of(dir.path()),
            [(kept.clone(), "out".into(), "failed".into(), "hi".into())]
        );
        let rows = raven_core::chat_history::ChatHistory::load(dir.path())
            .unwrap()
            .entries;
        let mut book = lock(&inner.book);
        assert_eq!(book.pendings[0].bound_mid.as_deref(), Some(kept.as_str()));
        let shown = views(&mut book, &rows, &OutboxSnap::default(), &[], 2);
        assert_eq!(shown.len(), 1);
        assert_eq!(
            (shown[0].id.as_str(), shown[0].state),
            ("pending-1", State::Failed)
        );
    }

    #[test]
    fn a_send_with_no_keeping_row_goes_as_before() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        lock(&inner.book).pendings.push(Pending {
            peer: peer.clone(),
            ..pending(Job::Running, None)
        });
        // Not kept: the send's word only says that it writes its row now.
        inner.own_row_named("pending-1", &"cd".repeat(16));
        {
            let book = lock(&inner.book);
            let p = &book.pendings[0];
            assert_eq!(
                (&p.kept, &p.kept_before, &p.bound_mid),
                (&None, &None, &None)
            );
            assert!(p.told);
            assert!(book.alias.is_empty());
        }
        assert!(rows_of(dir.path()).is_empty());

        // Its try ended (`run_send_job`) and it waits again: kept, and the
        // keeping row is gone when the send names its message: the send is
        // unbound again and finds its row as any send does.
        {
            let mut book = lock(&inner.book);
            book.pendings[0].job = Job::Queued;
            book.pendings[0].told = false;
        }
        inner.keep_until_sent("pending-1");
        let kept = lock(&inner.book).pendings[0].kept.clone().expect("kept");
        delete_row(dir.path(), &peer, &kept);
        inner.own_row_named("pending-1", &"cd".repeat(16));
        let book = lock(&inner.book);
        let p = &book.pendings[0];
        assert_eq!(
            (&p.kept, &p.kept_before, &p.bound_mid),
            (&None, &None, &None)
        );
        assert!(p.told, "kept again beside its own row");
        assert!(book.alias.is_empty());
    }

    /// The seventh review's last check: a send the pause's last moments left
    /// unkept goes once the resume releases it, maybe before the watcher's
    /// next beat. Once the CLI named its own row (no row kept the send),
    /// neither that beat nor a pause writes a keeping row beside it: one
    /// would show as Not sent beside the message if the app ended before
    /// the send did. Held back after all, it is kept at once.
    #[test]
    fn a_send_writing_its_own_row_is_not_kept_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        lock(&inner.book).pendings.push(Pending {
            peer: "ab".repeat(32),
            ..pending(Job::Running, None)
        });
        inner.own_row_named("pending-1", &"CD".repeat(16));
        assert!(lock(&inner.book).pendings[0].told);
        lock(&inner.watcher).keep_after_resume = 2;
        inner.keep_after_resume_beat();
        assert_eq!(lock(&inner.watcher).keep_after_resume, 0, "left for a beat");
        inner.keep_until_sent("pending-1");
        inner.keep_unfinished_sends_until(Instant::now() + Duration::from_secs(5), &|| false);
        assert!(rows_of(dir.path()).is_empty(), "kept beside its own row");
        assert_eq!(lock(&inner.book).pendings[0].kept, None);

        // Its next try comes during Keep watch's pause, which holds it back
        // before anything is written: its last word is over, and it is kept.
        {
            let mut w = lock(&inner.watcher);
            w.client_for_test = true;
            w.client_paused = true;
            w.pause_until = Some(Instant::now() + Duration::from_secs(5));
        }
        lock(&inner.book).pendings[0].job = Job::Queued;
        inner.run_send_job("pending-1");
        let kept = {
            let book = lock(&inner.book);
            let p = &book.pendings[0];
            assert!(!p.told);
            assert_eq!(p.job, Job::Queued);
            p.kept.clone().expect("not kept when held back")
        };
        let rows = rows_of(dir.path());
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(rows[0].0.eq_ignore_ascii_case(&kept) && rows[0].3 == "hi");
        assert_eq!(lock(&inner.send_queues).held.len(), 1);
    }

    /// The watcher's beats after a resume try what the pause left again
    /// while something is left, a set number of times; a new resume counts
    /// again, and what is kept is not tried again.
    #[test]
    fn the_beats_after_a_resume_try_again_while_something_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        lock(&inner.book).pendings.push(Pending {
            peer: "ab".repeat(32),
            ..pending(Job::Queued, None)
        });
        let beats = || lock(&inner.watcher).keep_after_resume;
        lock(&inner.watcher).keep_after_resume = 2;
        let held = raven_core::paths::DataDirLock::acquire(dir.path(), ".chat_history.lock.sqlite")
            .unwrap();
        inner.keep_after_resume_beat();
        assert_eq!(beats(), 1);
        inner.keep_after_resume_beat();
        assert_eq!(beats(), 0);
        drop(held);
        inner.keep_after_resume_beat();
        assert_eq!(
            lock(&inner.book).pendings[0].kept,
            None,
            "tried after its beats"
        );
        {
            let mut w = lock(&inner.watcher);
            w.client_for_test = true;
            w.client_paused = true;
            w.pause_until = Some(Instant::now() + Duration::from_secs(5));
        }
        assert!(inner.resume_client(None));
        assert!(beats() > 1);
        inner.keep_after_resume_beat();
        assert_eq!(beats(), 0, "tried again once kept");
        assert!(lock(&inner.book).pendings[0].kept.is_some());
    }

    #[test]
    fn a_send_is_not_kept_while_the_profile_cannot_be_opened() {
        let inner = Inner::new(Err("no profile in this test".into()));
        lock(&inner.book).pendings.push(pending(Job::Queued, None));
        inner.keep_until_sent("pending-1");
        assert_eq!(lock(&inner.book).pendings[0].kept, None);
    }

    /// Keep watch's pause keeps the sends that have not gone on disk within
    /// its budget, lock waits included: with the history's lock held
    /// elsewhere (the tunnel's node writing it) the keep fails when the
    /// budget ends, not after the lock's own 10 s, and the send is as it
    /// was; with the lock free it is kept. The step ends at a resume or a
    /// newer pause, asked before each send.
    #[test]
    fn the_pauses_keep_step_keeps_to_its_budget_and_ends_when_the_pause_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        for n in 1..=2 {
            lock(&inner.book).pendings.push(Pending {
                id: format!("pending-{n}"),
                peer: "ab".repeat(32),
                ..pending(Job::Queued, None)
            });
        }
        let kept = |n: usize| lock(&inner.book).pendings[n].kept.clone();
        let held = raven_core::paths::DataDirLock::acquire(dir.path(), ".chat_history.lock.sqlite")
            .unwrap();
        let began = Instant::now();
        inner.keep_unfinished_sends_until(began + Duration::from_millis(400), &|| false);
        let took = began.elapsed();
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(3),
            "{took:?}"
        );
        assert_eq!((kept(0), kept(1)), (None, None));
        drop(held);
        // Over after the first send: the second is left to the newer pause.
        let asked = std::cell::Cell::new(0);
        let over = || {
            asked.set(asked.get() + 1);
            asked.get() > 1
        };
        inner.keep_unfinished_sends_until(Instant::now() + Duration::from_secs(5), &over);
        assert!(kept(0).is_some());
        assert_eq!(kept(1), None);
        assert_eq!(rows_of(dir.path()).len(), 1);
    }

    /// A row written for nothing that cannot go at once (here the history's
    /// lock is held elsewhere; Keep watch's pause nearly over does the same:
    /// `a_write_during_the_pause_keeps_to_its_budget`) is not left behind as
    /// a Not sent beside the message: it goes at the next chance
    /// (`drop_orphans`, at a send's end and at the watcher's beat). Until
    /// then no chat shows it, and no send takes it for its own: a newer
    /// send of the same text to the same friend would lose its message
    /// when the row goes.
    #[test]
    fn a_row_that_cannot_go_at_once_goes_later() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        lock(&inner.book).pendings.push(Pending {
            peer: peer.clone(),
            ..pending(Job::Queued, None)
        });
        inner.keep_until_sent("pending-1");
        let history = raven_core::chat_history::ChatHistory::load(dir.path())
            .unwrap()
            .entries;
        assert_eq!(history.len(), 1);
        let kept = history[0].message_id_hex.to_ascii_lowercase();
        {
            // It ended on a row of its own (not in this read).
            let mut book = lock(&inner.book);
            book.pendings[0].job = Job::Done;
            book.pendings[0].bound_mid = Some("ef".repeat(16));
            // A newer send of the same text to the same friend, no row yet.
            book.pendings.push(Pending {
                id: "pending-2".into(),
                peer: peer.clone(),
                ..pending(Job::Running, None)
            });
        }
        let held = raven_core::paths::DataDirLock::acquire(dir.path(), ".chat_history.lock.sqlite")
            .unwrap();
        raven_core::paths::with_lock_deadline(Instant::now() + Duration::from_millis(200), || {
            inner.drop_kept("pending-1");
        });
        assert_eq!(lock(&inner.book).orphans.len(), 1);
        {
            let mut book = lock(&inner.book);
            let shown = views(&mut book, &history, &OutboxSnap::default(), &[], 2);
            assert!(
                shown
                    .iter()
                    .all(|v| v.mid.as_deref() != Some(kept.as_str())),
                "shown: {shown:?}"
            );
            assert!(
                shown.iter().any(|v| v.id == "pending-2"),
                "the newer send shows as itself: {shown:?}"
            );
            assert_eq!(book.pendings[1].bound_mid, None, "no send takes it");
        }
        // Still held: it waits for the next chance.
        let began = Instant::now();
        inner.drop_orphans(SHORT_LOCK_WAIT);
        assert!(began.elapsed() < Duration::from_secs(4));
        assert_eq!(lock(&inner.book).orphans.len(), 1);
        drop(held);
        assert_eq!(rows_of(dir.path()).len(), 1, "still there");
        inner.drop_orphans(SHORT_LOCK_WAIT);
        assert!(lock(&inner.book).orphans.is_empty());
        assert!(rows_of(dir.path()).is_empty(), "gone");
    }

    /// Within Keep watch's pause (this engine the client of the tunnel's
    /// node), the history's reads and writes on threads of this engine wait
    /// for its lock only until [`PAUSE_WRITE_MARGIN`] before the pause's
    /// budget ends and take no lock after that moment, a free one neither;
    /// past it they do not start: iOS may suspend the app as soon as the
    /// pause answered, and a lock held then ends it (0xdead10cc). Then a
    /// send asked for is refused, a send held back waits unkept, a send
    /// that ended unsent is not kept yet and a keeping row its send no
    /// longer needs stays, hidden. The first beat after the resume keeps
    /// what was left and takes the row out.
    #[test]
    fn a_write_during_the_pause_keeps_to_its_budget() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        let old = "cd".repeat(16);
        bridge::record_not_sent_as(dir.path(), &peer, "old", 1, &old).unwrap();
        assert_eq!(inner.within_pause(|| 7), Some(7), "no pause");
        let pause_for = |budget: Duration| {
            let mut w = lock(&inner.watcher);
            w.client_for_test = true;
            w.client_paused = true;
            let until = Instant::now() + budget;
            w.pause_until = Some(until);
            until
        };
        // Its lock waits end before the budget does, by the clock
        // (`raven_core::paths::with_lock_deadline`; that late naps do not add
        // up past the deadline is tested there). A shared machine can still
        // hold this thread back once for longer than the margin: one of three
        // tries has to end in time. None may end before the wait was over.
        let held = raven_core::paths::DataDirLock::acquire(dir.path(), ".chat_history.lock.sqlite")
            .unwrap();
        let mut over = Vec::new();
        for _ in 0..3 {
            let until = pause_for(Duration::from_millis(1500));
            assert!(crate::node::paused_here(&inner));
            assert_eq!(crate::node::pause_deadline(&inner), Some(until));
            let last = until - PAUSE_WRITE_MARGIN;
            let wrote =
                inner.within_pause(|| bridge::record_not_sent(dir.path(), &peer, "hi", 2).is_ok());
            let ended = Instant::now();
            assert_eq!(wrote, Some(false));
            assert!(
                ended + Duration::from_millis(150) >= last,
                "gave up {:?} before its last moment",
                last.saturating_duration_since(ended)
            );
            if ended < until {
                over.clear();
                break;
            }
            over.push(ended.saturating_duration_since(until));
        }
        drop(held);
        assert!(over.is_empty(), "past the budget's end each time: {over:?}");
        // No lock after that moment, a free one neither, also after a wait
        // inside the engine.
        let until = pause_for(Duration::from_millis(1500));
        let last = until - PAUSE_WRITE_MARGIN;
        let wrote = inner.within_pause(|| {
            std::thread::sleep(
                last.saturating_duration_since(Instant::now()) + Duration::from_millis(20),
            );
            bridge::record_not_sent(dir.path(), &peer, "hi", 2)
        });
        let refused = wrote
            .expect("it started in time")
            .expect_err("a free lock was taken past the moment");
        assert!(
            refused.contains(raven_core::paths::NO_NEW_LOCK_TEXT),
            "{refused}"
        );
        // Nearly spent: nothing starts.
        pause_for(Duration::from_millis(300));
        assert_eq!(inner.within_pause(|| 7), None);
        let asked = inner.take_send(&max(true, false), "new".into(), None);
        assert_eq!(asked.err().map(|e| e.code), Some(code::NODE_NOT_RUNNING));
        {
            let mut book = lock(&inner.book);
            assert!(book.pendings.is_empty(), "a refused send was taken");
            book.pendings.push(Pending {
                peer: peer.clone(),
                ..pending(Job::Queued, None)
            });
            // Ended on a row of its own (not in this history), its keeping
            // row `old` no longer needed.
            book.pendings.push(Pending {
                id: "pending-2".into(),
                peer: peer.clone(),
                kept: Some(old.clone()),
                bound_mid: Some("ef".repeat(16)),
                ..pending(Job::Done, None)
            });
            book.pendings.push(Pending {
                id: "pending-3".into(),
                peer: peer.clone(),
                body: "not sent".into(),
                ..pending(Job::Done, Some(Outcome::NotSent { meet_first: false }))
            });
        }
        inner.hold_send("pending-1", &peer, "");
        inner.drop_kept("pending-2");
        inner.keep_unsent("pending-3");
        {
            let book = lock(&inner.book);
            assert_eq!(book.pendings[0].kept, None, "a held send was kept");
            assert_eq!(book.pendings[2].bound_mid, None, "an unsent one was kept");
            assert_eq!(book.orphans, [(peer.clone(), old.clone())]);
            assert!(book.gone.contains(&old));
        }
        assert_eq!(
            lock(&inner.send_queues).held,
            [("pending-1".to_owned(), peer.clone())]
        );
        assert_eq!(rows_of(dir.path()).len(), 1, "written or taken out");
        // The row waits for the resume.
        inner.drop_orphans(Duration::ZERO);
        assert_eq!(lock(&inner.book).orphans.len(), 1);
        assert!(inner.resume_client(Some(1)));
        assert!(crate::node::pause_deadline(&inner).is_none());
        assert_eq!(inner.within_pause(|| 7), Some(7), "resumed");
        // The first beat after it.
        assert!(std::mem::take(&mut lock(&inner.watcher).keep_after_resume) > 0);
        assert!(!inner.keep_what_the_pause_left(), "something is left");
        inner.drop_orphans(Duration::ZERO);
        let (held_kept, unsent) = {
            let book = lock(&inner.book);
            assert!(book.orphans.is_empty());
            (
                book.pendings[0].kept.clone(),
                book.pendings[2].bound_mid.clone(),
            )
        };
        let rows = rows_of(dir.path());
        let has = |mid: &Option<String>, text: &str| {
            mid.as_ref().is_some_and(|m| {
                rows.iter()
                    .any(|r| r.0.eq_ignore_ascii_case(m) && r.3 == text)
            })
        };
        assert!(has(&held_kept, "hi"), "the held send is not kept: {rows:?}");
        assert!(
            has(&unsent, "not sent"),
            "the unsent one is not kept: {rows:?}"
        );
        assert!(
            rows.iter().all(|r| !r.0.eq_ignore_ascii_case(&old)),
            "the row is still there"
        );
        assert_eq!(rows.len(), 2, "{rows:?}");
    }

    /// What a pause left is kept at the watcher's beats after the resume,
    /// each keep waiting for the history's lock only a moment: while the
    /// lock is held elsewhere it is left for the next beat, and nothing is
    /// tried while a new pause holds the engine.
    #[test]
    fn what_a_pause_left_waits_for_the_history_only_a_moment() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        lock(&inner.book).pendings.push(Pending {
            peer: "ab".repeat(32),
            ..pending(Job::Queued, None)
        });
        let held = raven_core::paths::DataDirLock::acquire(dir.path(), ".chat_history.lock.sqlite")
            .unwrap();
        let began = Instant::now();
        assert!(inner.keep_what_the_pause_left(), "nothing was left");
        assert!(
            began.elapsed() < Duration::from_secs(3),
            "{:?}",
            began.elapsed()
        );
        assert_eq!(lock(&inner.book).pendings[0].kept, None);
        drop(held);
        {
            let mut w = lock(&inner.watcher);
            w.client_for_test = true;
            w.client_paused = true;
            w.pause_until = Some(Instant::now() + Duration::from_secs(5));
        }
        assert!(inner.keep_what_the_pause_left(), "nothing was left");
        assert_eq!(lock(&inner.book).pendings[0].kept, None, "kept in a pause");
        assert!(inner.resume_client(None));
        assert!(!inner.keep_what_the_pause_left(), "something is left");
        assert!(lock(&inner.book).pendings[0].kept.is_some());
    }

    /// Keep watch's pause itself, with a message not kept yet and the
    /// history's lock held elsewhere (the tunnel's node writing it): it
    /// answers within its budget, and the message is as it was until the
    /// resume, after which it can be kept.
    #[test]
    fn the_pause_answers_within_its_budget_while_the_history_is_held_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        lock(&inner.book).pendings.push(Pending {
            peer: "ab".repeat(32),
            ..pending(Job::Queued, None)
        });
        let held = raven_core::paths::DataDirLock::acquire(dir.path(), ".chat_history.lock.sqlite")
            .unwrap();
        let began = Instant::now();
        let st = inner.pause_client(dir.path(), Duration::from_millis(800), Some(1));
        let took = began.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}: {st}");
        assert!(st["stale"].is_null(), "{st}");
        assert_eq!(lock(&inner.book).pendings[0].kept, None);
        drop(held);
        assert!(inner.resume_client(Some(2)));
        inner.keep_until_sent("pending-1");
        assert!(lock(&inner.book).pendings[0].kept.is_some());
    }

    #[test]
    fn a_keeping_row_under_the_messages_id_reads_sending_while_the_send_runs() {
        let running = pending(Job::Running, None);
        assert_eq!(
            state_of(Some("failed"), None, Some(&running), 2).0,
            State::Sending
        );
        let queued = pending(Job::Queued, None);
        assert_eq!(
            state_of(Some("failed"), None, Some(&queued), 2).0,
            State::Sending
        );
        // Ended, or not this run's send: the row's word stands.
        let ended = pending(Job::Done, Some(Outcome::NotSent { meet_first: false }));
        assert_eq!(
            state_of(Some("failed"), None, Some(&ended), 2).0,
            State::Failed
        );
        assert_eq!(state_of(Some("failed"), None, None, 2).0, State::Failed);
        assert_eq!(
            state_of(Some("cancelled"), None, Some(&running), 2).0,
            State::Failed
        );
    }

    /// The profile was locked elsewhere (`raven lock`) and this engine has
    /// not seen it yet: the send its worker held back for the lock waits
    /// for the unlock, and is not let go again at once (and so again and
    /// again: a send, a refusal, a hold, until the watcher's next look).
    #[test]
    fn a_send_held_by_a_lock_seen_only_in_its_refusal_waits_for_the_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        lock(&inner.book).pendings.push(Pending {
            peer: peer.clone(),
            ..pending(Job::Queued, None)
        });
        assert!(!inner.locked());
        inner.hold_send("pending-1", &peer, raven_core::privacy::LOCKED_V2_TEXT);
        let queues = lock(&inner.send_queues);
        assert_eq!(queues.held, [("pending-1".to_owned(), peer.clone())]);
        assert!(
            queues.by_peer.is_empty() && queues.flying.is_empty(),
            "it went again: {queues:?}"
        );
    }

    /// A friend's send that is held back keeps its place: the friend's
    /// newer one waits behind it (its release puts it first), and no other
    /// friend's send waits for it.
    #[test]
    fn a_friends_newer_send_waits_while_an_older_one_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        let mut queues = lock(&inner.send_queues);
        queues.held.push(("older".into(), peer.clone()));
        inner
            .enqueue_locked(&mut queues, "newer", &peer, false)
            .unwrap();
        assert!(
            queues.flying.is_empty(),
            "the newer one started: {queues:?}"
        );
        assert_eq!(queues.by_peer[&peer], ["newer"]);
        // Released: the older one first, then the newer one.
        let held = std::mem::take(&mut queues.held);
        for (id, peer) in held.into_iter().rev() {
            Inner::queue_locked(&mut queues, &id, &peer, true);
        }
        assert_eq!(queues.by_peer[&peer], ["older", "newer"]);
    }

    #[test]
    fn a_send_unfinished_at_the_pause_is_kept_as_not_sent() {
        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Ok(dir.path().to_path_buf()));
        let peer = "ab".repeat(32);
        lock(&inner.book).pendings.push(Pending {
            peer: peer.clone(),
            ..pending(Job::Queued, None)
        });
        inner.keep_unfinished_sends();
        let kept = lock(&inner.book).pendings[0].kept.clone();
        let rows = raven_core::chat_history::ChatHistory::load(dir.path())
            .unwrap()
            .entries;
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = &rows[0];
        assert_eq!(
            (
                row.direction.as_str(),
                row.delivery.as_str(),
                row.body.as_str()
            ),
            ("out", "failed", "hi")
        );
        assert_eq!(kept.as_deref(), Some(row.message_id_hex.as_str()));
        // Kept once: a second pause writes nothing more.
        inner.keep_unfinished_sends();
        let again = raven_core::chat_history::ChatHistory::load(dir.path()).unwrap();
        assert_eq!(again.entries.len(), 1);

        let mut book = std::mem::take(&mut *lock(&inner.book));
        let shown = views(&mut book, &rows, &OutboxSnap::default(), &[], 2);
        let ids: Vec<&str> = shown.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["pending-1"], "one bubble for the text");
        assert_eq!(shown[0].state, State::Sending);
    }

    /// E1: "Waiting for win-c · until –". A message that starts waiting
    /// before raven-node's outbox lists it has no deadline yet; when the
    /// deadline shows up, a `state` event carries it to the apps.
    #[test]
    fn a_deadline_that_shows_up_later_is_told() {
        let inner = Inner::new(Err("no profile in this test".into()));
        let mut book = MessageBook::default();
        let seen = |inner: &Inner, after: u64| inner.events.poll(after);
        // The first look only notes what is there.
        inner.observe_messages(
            &mut book,
            &[out_view("pending-1", None, State::Sending, None)],
            5,
        );
        let start = seen(&inner, 0).seq;
        inner.observe_messages(
            &mut book,
            &[out_view("pending-1", None, State::Waiting, None)],
            6,
        );
        let b = seen(&inner, start);
        assert_eq!(b.events.len(), 1, "{:?}", b.events);
        assert_eq!(b.events[0]["kind"], "state");
        assert!(b.events[0].get("until_ms").is_none_or(Value::is_null));
        let waiting = out_view("pending-1", Some("ab"), State::Waiting, Some(9_000_000));
        inner.observe_messages(&mut book, std::slice::from_ref(&waiting), 7);
        let b2 = seen(&inner, b.seq);
        assert_eq!(b2.events.len(), 1, "{:?}", b2.events);
        assert_eq!(b2.events[0]["kind"], "state");
        assert_eq!(b2.events[0]["state"], "waiting");
        assert_eq!(b2.events[0]["until_ms"], 9_000_000);
        // Nothing changed: nothing told.
        inner.observe_messages(&mut book, std::slice::from_ref(&waiting), 8);
        assert!(seen(&inner, b2.seq).events.is_empty());
    }

    fn max(verified: bool, blocked: bool) -> ContactView {
        ContactView {
            pub_hex: "cd".repeat(32),
            address: "rvn1max".into(),
            label: "Max".into(),
            petname: "Max".into(),
            pinned: verified,
            blocked,
            lan_dial: String::new(),
            internet_dial: String::new(),
            p2p: String::new(),
        }
    }

    /// raven-node's outbox lists `ab` as written and held by Max (route
    /// record live), or as delivered once the record that named Max is gone.
    fn held_by_max(delivered: bool) -> OutboxSnap {
        let item = if delivered {
            item("delivered", 0)
        } else {
            OutboxItem {
                in_custody: 1,
                ..item("sent", 0)
            }
        };
        OutboxSnap {
            answered: true,
            worker_running: true,
            items: HashMap::from([("ab".to_owned(), item)]),
            holders: if delivered {
                HashMap::new()
            } else {
                HashMap::from([("ab".to_owned(), vec!["cd".repeat(32)])])
            },
            ..Default::default()
        }
    }

    /// APP-02: a message of yours a friend holds names them (`via_name`),
    /// and `via_friend` says whether they are a friend you verified and have
    /// not blocked, on the message and on its `state` event, so an app
    /// never shows that name as a friend's when it is not.
    #[test]
    fn a_holder_reads_as_a_friend_only_while_verified_and_not_blocked() {
        let history = vec![entry("ab", "out", "hi", "queued")];
        for (verified, blocked, friend) in [
            (true, false, true),
            (false, false, false),
            (true, true, false),
            (false, true, false),
        ] {
            let mut book = MessageBook::default();
            let v = views(
                &mut book,
                &history,
                &held_by_max(false),
                &[max(verified, blocked)],
                10,
            );
            let message = v[0].json();
            assert_eq!(message["path_kind"], "friend", "{message}");
            assert_eq!(message["via_name"], "Max", "{message}");
            assert_eq!(
                message["via_friend"], friend,
                "verified {verified}, blocked {blocked}: {message}"
            );
            let told = state_fields(&v[0]);
            assert_eq!(told["via_friend"], friend, "{told}");
        }
        // Nobody holds it: neither field.
        let mut book = MessageBook::default();
        let v = views(
            &mut book,
            &history,
            &OutboxSnap::default(),
            &[max(true, false)],
            10,
        );
        let message = v[0].json();
        assert!(message.get("via_name").is_none(), "{message}");
        assert!(message.get("via_friend").is_none(), "{message}");
    }

    /// The name of the friend that held a message of this run is kept with
    /// it once the record that named them is gone, and `via_friend` follows
    /// that friend as they are now: a block is told with a `state` event,
    /// and the receipt says it too.
    #[test]
    fn a_kept_holder_is_a_friend_as_they_are_now() {
        let inner = Inner::new(Err("no profile in this test".into()));
        let seen = |inner: &Inner, after: u64| inner.events.poll(after);
        let mut book = MessageBook::default();
        book.pendings.push(pending(Job::Done, Some(Outcome::Sent)));
        let queued = vec![entry("ab", "out", "hi", "queued")];
        let held = views(
            &mut book,
            &queued,
            &held_by_max(false),
            &[max(true, false)],
            10,
        );
        assert_eq!(held[0].id, "pending-1");
        assert_eq!(held[0].json()["via_friend"], true, "{:?}", held[0]);
        // The first look only notes what is there.
        inner.observe_messages(&mut book, &held, 10);
        let start = seen(&inner, 0).seq;
        // Max is blocked while Max holds it: the apps are told.
        let blocked = views(
            &mut book,
            &queued,
            &held_by_max(false),
            &[max(true, true)],
            11,
        );
        inner.observe_messages(&mut book, &blocked, 11);
        let b = seen(&inner, start);
        assert_eq!(b.events.len(), 1, "{:?}", b.events);
        assert_eq!(b.events[0]["kind"], "state");
        assert_eq!(b.events[0]["via_name"], "Max");
        assert_eq!(b.events[0]["via_friend"], false, "{:?}", b.events);
        // Delivered: the record that named Max is gone, the name kept.
        let done = vec![entry("ab", "out", "hi", "delivered")];
        let delivered = views(&mut book, &done, &held_by_max(true), &[max(true, true)], 12);
        assert_eq!(delivered[0].state, State::Delivered);
        let message = delivered[0].json();
        assert_eq!(message["via_name"], "Max", "{message}");
        assert_eq!(message["via_friend"], false, "{message}");
        inner.observe_messages(&mut book, &delivered, 12);
        let b2 = seen(&inner, b.seq);
        let receipt = b2
            .events
            .iter()
            .find(|e| e["kind"] == "receipt")
            .unwrap_or_else(|| panic!("no receipt: {:?}", b2.events));
        assert_eq!(receipt["via_name"], "Max", "{receipt}");
        assert_eq!(receipt["via_friend"], false, "{receipt}");
        // Unblocked and verified: true again, on the kept name too.
        let again = views(
            &mut book,
            &done,
            &held_by_max(true),
            &[max(true, false)],
            13,
        );
        assert_eq!(again[0].json()["via_friend"], true, "{:?}", again[0]);
    }

    #[test]
    fn delivered_needs_a_receipt_and_beats_everything() {
        let now = 1_000_000;
        // A send that only wrote the message is sent, never delivered.
        assert_eq!(
            state_of(Some("queued"), Some(&item("sent", 0)), None, now).0,
            State::Sent
        );
        assert_eq!(
            state_of(
                None,
                None,
                Some(&pending(Job::Done, Some(Outcome::Sent))),
                now
            )
            .0,
            State::Sent
        );
        // The history's verified receipt wins over an older outbox answer.
        assert_eq!(
            state_of(Some("delivered"), Some(&item("queued", 0)), None, now).0,
            State::Delivered
        );
        assert_eq!(state_of(Some("read"), None, None, now).0, State::Delivered);
        let delivered = pending(
            Job::Done,
            Some(Outcome::Delivered {
                path: path_words("lan"),
            }),
        );
        assert_eq!(
            state_of(None, None, Some(&delivered), now).0,
            State::Delivered
        );
    }

    #[test]
    fn waiting_has_its_deadline_and_runs_out_honestly() {
        let now = 1_000_000;
        assert_eq!(
            state_of(Some("queued"), Some(&item("queued", now + 5)), None, now),
            (State::Waiting, Some(now + 5))
        );
        assert_eq!(
            state_of(Some("queued"), Some(&item("queued", now - 5)), None, now).0,
            State::TimeRanOut
        );
        assert_eq!(
            state_of(Some("expired"), None, None, now).0,
            State::TimeRanOut
        );
        assert_eq!(
            state_of(Some("cancelled"), None, None, now).0,
            State::Failed
        );
        assert_eq!(
            state_of(Some("queued"), Some(&item("held", 0)), None, now).0,
            State::Waiting
        );
        // While its own job runs it is sending, whatever the row says.
        assert_eq!(
            state_of(
                Some("queued"),
                None,
                Some(&pending(Job::Running, None)),
                now
            )
            .0,
            State::Sending
        );
    }

    #[test]
    fn not_sent_tells_meet_first_apart() {
        let now = 1;
        let meet = pending(Job::Done, Some(Outcome::NotSent { meet_first: true }));
        assert_eq!(
            state_of(None, None, Some(&meet), now).0,
            State::NotSentMeetFirst
        );
        let other = pending(Job::Done, Some(Outcome::NodeUnavailable));
        assert_eq!(state_of(None, None, Some(&other), now).0, State::Failed);
        assert_eq!(state_of(Some(""), None, None, now).0, State::Sent);
        // The `failed` row kept for it after a restart (E1) doesn't change
        // what this run says; the row alone, after a restart, is failed.
        assert_eq!(
            state_of(Some("failed"), None, Some(&meet), now).0,
            State::NotSentMeetFirst
        );
        assert_eq!(
            state_of(Some("failed"), None, Some(&other), now).0,
            State::Failed
        );
        assert_eq!(state_of(Some("failed"), None, None, now).0, State::Failed);
    }

    /// E1: a delivery more than a minute after the message was written says
    /// when it came (API.md `delivered_at_ms`, Details); a quick one doesn't.
    #[test]
    fn a_late_delivery_says_when_it_came() {
        let written = 1_000_000;
        let mut v = out_view("pending-1", Some("ab"), State::Delivered, None);
        v.at_ms = written;
        v.delivered_at_ms = Some(written + 30_000);
        assert_eq!(v.late_delivery(), None);
        assert!(v.json().get("delivered_at_ms").is_none());
        let (status, _, _) = details_text(&v, "win-c", true, written + 40_000);
        assert_eq!(
            status,
            "Delivered. win-c's Raven confirmed it with a signed receipt."
        );
        v.delivered_at_ms = Some(written + 2 * 60_000);
        assert_eq!(v.json()["delivered_at_ms"], written + 2 * 60_000);
        let (status, _, _) = details_text(&v, "win-c", true, written + 3 * 60_000);
        assert!(
            status.starts_with("Delivered ")
                && status.ends_with(". win-c's Raven confirmed it with a signed receipt."),
            "{status}"
        );
    }

    fn entry(mid: &str, direction: &str, body: &str, delivery: &str) -> ChatHistoryEntry {
        ChatHistoryEntry {
            message_id_hex: mid.into(),
            direction: direction.into(),
            peer_petname: String::new(),
            peer_tag: String::new(),
            peer_pub_hex: "aa".into(),
            created_at_ms: 5,
            delivery: delivery.into(),
            preview: body.into(),
            body: body.into(),
            stored_at_ms: None,
            id_conflict: false,
        }
    }

    #[test]
    fn a_send_binds_to_its_own_new_row_only() {
        let mut book = MessageBook::default();
        let mut p = pending(Job::Running, None);
        p.snapshot.insert("old".into());
        book.pendings.push(p);
        let history = vec![
            entry("old", "out", "hi", "delivered"),
            entry("other", "out", "different", "queued"),
            entry("mine", "out", "hi", "queued"),
        ];
        bind(&mut book, &history);
        assert_eq!(book.pendings[0].bound_mid.as_deref(), Some("mine"));
        let v = views(&mut book, &history, &OutboxSnap::default(), &[], 10);
        let ids: Vec<&str> = v.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["old", "other", "pending-1"]);
        assert_eq!(v[2].state, State::Sending);
        // A send that wrote nothing never takes a row.
        let mut book = MessageBook::default();
        book.pendings
            .push(pending(Job::Done, Some(Outcome::NodeUnavailable)));
        bind(&mut book, &history);
        assert_eq!(book.pendings[0].bound_mid, None);
    }

    /// Field test 2026-11-02 (an iPhone in Airplane Mode with Bluetooth on):
    /// a message nearby could not reach at first waited in raven-node's
    /// outbox, which tried Tor (not reachable) and then delivered it over
    /// Bluetooth; the chat said "Delivered · Tor" for good. The history
    /// turns delivered before the outbox's list does (the list is read up to
    /// 1.5 s old, and the worker applies an attempt's outcome when the
    /// attempt ends), and the list still named the failed Tor try. The
    /// outbox's carrier says the way once the outbox saw it delivered, or
    /// when its last attempt wrote it; until then nothing is kept, and
    /// raven-node's last delivery to the friend says the way.
    #[test]
    fn a_delivery_never_takes_the_carrier_of_a_try_that_reached_nobody() {
        let mut book = MessageBook::default();
        book.pendings.push(pending(
            Job::Done,
            Some(Outcome::Waiting {
                background: true,
                connect: true,
            }),
        ));
        let history = vec![entry("ab", "out", "hi", "delivered")];
        let listed = |state: &str, carrier: &str, code: &str| OutboxSnap {
            answered: true,
            worker_running: true,
            items: HashMap::from([(
                "ab".to_owned(),
                OutboxItem {
                    carrier: carrier.into(),
                    last_error_code: code.into(),
                    ..item(state, 0)
                },
            )]),
            ..Default::default()
        };
        let tor_lost = listed("queued", "onion_dial", "NOT_REACHABLE");
        let v = views(&mut book, &history, &tor_lost, &[], 10);
        assert_eq!(
            (v[0].id.as_str(), v[0].state),
            ("pending-1", State::Delivered)
        );
        assert_eq!(v[0].path, None, "Tor reached nobody");
        assert_eq!(book.pendings[0].path, None, "nothing kept");
        // Written over p2p, no receipt yet, then a Tor try failed: the same.
        let written_then_lost = listed("sent", "onion_dial", "NOT_REACHABLE");
        let v = views(&mut book, &history, &written_then_lost, &[], 10);
        assert_eq!(v[0].path, None);
        // The outbox saw it delivered over Bluetooth: that way, kept.
        let nearby = listed("delivered", "nearby_dial", "");
        let v = views(&mut book, &history, &nearby, &[], 10);
        assert_eq!(v[0].path.as_ref().map(|p| p.kind), Some("nearby"));
        let v = views(&mut book, &history, &tor_lost, &[], 10);
        assert_eq!(v[0].path.as_ref().map(|p| p.kind), Some("nearby"));
        // Its last attempt wrote it (the receipt came on another link).
        let mut book = MessageBook::default();
        book.pendings.push(pending(Job::Done, Some(Outcome::Sent)));
        let written = listed("sent", "p2p_dial", "NO_ACK_YET");
        let v = views(&mut book, &history, &written, &[], 10);
        assert_eq!(v[0].path.as_ref().map(|p| p.kind), Some("p2p"));
    }

    /// A stop says a message may have arrived, and a send again that it may
    /// show twice, once raven-node's outbox says an attempt wrote it or may
    /// have, whatever its send said (one that never reached the friend's
    /// Raven) and whatever its state; its own send's words count before the
    /// outbox lists or tries it; with neither, as before (an older
    /// raven-node sends no `may_have_left`).
    #[test]
    fn a_later_write_or_its_own_send_says_it_may_have_arrived() {
        let never = Outcome::Waiting {
            background: true,
            connect: true,
        };
        let on_its_way = Outcome::Waiting {
            background: true,
            connect: false,
        };
        let tried = OutboxItem {
            attempts: 2,
            ..item("queued", 0)
        };
        let maybe = OutboxItem {
            may_have_left: true,
            ..tried.clone()
        };
        let waiting = State::Waiting;
        // A send that reached nothing, tried again by raven-node.
        assert!(!stop_may_have_arrived(Some(&tried), waiting, Some(&never)));
        assert!(!may_arrive_twice(Some(&tried), Some(&never)));
        // One of its tries may have written it: still queued.
        assert!(stop_may_have_arrived(Some(&maybe), waiting, Some(&never)));
        assert!(may_arrive_twice(Some(&maybe), Some(&never)));
        // Ended, its time run out.
        let expired = OutboxItem {
            may_have_left: true,
            ..item("expired", 0)
        };
        assert!(may_arrive_twice(Some(&expired), Some(&never)));
        // Written once, whatever its send said.
        let sent = item("sent", 0);
        assert!(stop_may_have_arrived(
            Some(&sent),
            State::Sent,
            Some(&never)
        ));
        assert!(may_arrive_twice(Some(&sent), Some(&never)));
        // Its own dial broke on its way: before the outbox lists or tries it.
        let listed = item("queued", 0);
        assert!(stop_may_have_arrived(
            Some(&listed),
            waiting,
            Some(&on_its_way)
        ));
        assert!(stop_may_have_arrived(None, waiting, Some(&on_its_way)));
        assert!(may_arrive_twice(None, Some(&on_its_way)));
        // Not sent by this session: raven-node tried it, or its history
        // says it was sent.
        assert!(!stop_may_have_arrived(Some(&listed), waiting, None));
        assert!(stop_may_have_arrived(Some(&tried), waiting, None));
        assert!(stop_may_have_arrived(None, State::Sent, None));
        assert!(!stop_may_have_arrived(None, waiting, None));
        assert!(may_arrive_twice(None, None));
        // Nothing was queued.
        let not_sent = Outcome::NotSent { meet_first: false };
        assert!(!stop_may_have_arrived(None, waiting, Some(&not_sent)));
        assert!(!may_arrive_twice(None, Some(&not_sent)));
    }

    /// A stop and a send again read the message's own outbox item and send:
    /// one whose send never reached the friend's Raven, which a later try of
    /// raven-node's may have written (still queued).
    #[test]
    fn a_messages_stop_and_send_again_read_its_outbox_item_and_its_send() {
        let mut book = MessageBook::default();
        book.pendings.push(pending(
            Job::Done,
            Some(Outcome::Waiting {
                background: true,
                connect: true,
            }),
        ));
        let history = vec![entry("ab", "out", "hi", "queued")];
        let listed = |may_have_left: bool| OutboxSnap {
            answered: true,
            worker_running: true,
            items: HashMap::from([(
                "ab".to_owned(),
                OutboxItem {
                    attempts: 2,
                    may_have_left,
                    ..item("queued", 0)
                },
            )]),
            ..Default::default()
        };
        let v = views(&mut book, &history, &listed(false), &[], 10);
        assert_eq!(
            (v[0].id.as_str(), v[0].state),
            ("pending-1", State::Waiting)
        );
        assert!(!v[0].stop_may_have_arrived());
        assert!(!v[0].may_arrive_twice());
        let v = views(&mut book, &history, &listed(true), &[], 10);
        assert_eq!(v[0].state, State::Waiting);
        assert!(v[0].stop_may_have_arrived());
        assert!(v[0].may_arrive_twice());
    }

    #[test]
    fn deadlines_read_after_until() {
        let now = 1_760_000_000_000;
        assert_eq!(
            deadline_words(now + 30_000, now),
            "less than a minute from now"
        );
        assert_eq!(
            deadline_words(now + 45 * 60_000, now),
            "about 45 minutes from now"
        );
        assert_eq!(
            deadline_words(now + 22 * 3_600_000, now),
            "about 22 hours from now"
        );
        assert_eq!(deadline_words(now - 1, now), "less than a minute from now");
    }

    #[test]
    fn paths_read_as_the_design_names_them() {
        let text = |c: &str, p: &str, relays: &[&str]| {
            let relays: Vec<String> = relays.iter().map(|r| (*r).to_owned()).collect();
            path_label(c, p, &relays).map(|l| (l.kind, l.text))
        };
        assert_eq!(
            text("lan_dial", "", &[]),
            Some(("lan", "LAN direct".into()))
        );
        assert_eq!(
            text("internet_dial", "", &[]),
            Some(("internet", "Internet direct".into()))
        );
        assert_eq!(
            text("p2p_dial", "hole_punched", &[]),
            Some(("p2p_hole_punched", "p2p \u{00B7} hole punched".into()))
        );
        assert_eq!(
            text("p2p_dial", "relayed", &["tcp", "wss"]),
            Some(("p2p_relayed", "p2p \u{00B7} relayed".into()))
        );
        assert_eq!(
            text("p2p_dial", "relayed", &["wss", "wss-proxy"]),
            Some(("websocket", "p2p \u{00B7} relayed over WebSocket".into()))
        );
        assert_eq!(text("p2p_dial", "", &[]), Some(("p2p", "p2p".into())));
        assert_eq!(
            text("nearby_dial", "", &[]),
            Some(("nearby", "Bluetooth nearby".into()))
        );
        assert_eq!(text("", "", &[]), None);
        // Friends carrying it: a letter first, then passed on, then held.
        let mut held = item("sent", 0);
        assert_eq!(carried_label(&held, false), None);
        held.in_custody = 1;
        assert_eq!(carried_label(&held, false).unwrap().kind, "friend");
        held.custody_forwarded = true;
        assert_eq!(carried_label(&held, false).unwrap().kind, "handoff");
        assert_eq!(carried_label(&held, true).unwrap().kind, "letter");
        // Every kind has its words.
        for (kind, words) in PATH_KINDS {
            assert_eq!(path_words(kind).text, words);
        }
    }
}

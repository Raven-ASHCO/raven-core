//! The background program, raven-node: `node.*`, the watcher behind
//! `events.poll`, and the start a send makes.
//!
//! Adapted from the terminal app's `tui/node.rs` (branch
//! feature/terminal-app): its Status read as the CLI reads it, a start that
//! runs the CLI's own (ext.rs, through the engine bridge) and remembers
//! whether this app started the node, and the stop rules (OD-16): never a
//! login service; on Unix the process this profile's Status names; on
//! Windows only a process this app started that Status still names.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Weak;
use std::time::{Duration, Instant};

use ash_engine::engine::{self as bridge, NodeReach, NotReceiving};
use raven_core::ipc::{ContactPath, IpcRequest, IpcResponse};
use serde_json::{json, Value};

use crate::engine::{build_kind, lock, now_ms, Inner};
use crate::envelope::{code, ApiError, Args, OpResult};
use crate::explain;
use crate::profile::KeyLoad;

/// How long one Status may take: a healthy node answers at once.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// The watcher's beat.
const TICK: Duration = Duration::from_secs(1);
/// The watcher stops when nobody polled for this long.
pub(crate) const WATCH_IDLE_STOP: Duration = Duration::from_secs(30);
/// Keep watch's `node.pause` takes at most this long in all by default
/// (`budget_ms`): the watcher's beat under way and this engine's own work
/// (its sends, the pictures pass) get that long to end. The app calls it
/// once its own wait for its sends is over and the hand off is made, with
/// at least 10 s of the time iOS gives it left (the iPhone app's
/// `enteredBackground`).
const CLIENT_PAUSE_BUDGET: Duration = Duration::from_secs(6);
/// The largest `budget_ms` of Keep watch's `node.pause`.
pub(crate) const CLIENT_PAUSE_MOST_MS: u64 = 20_000;
/// How often Keep watch's `node.pause` looks whether the work it waits
/// for ended.
const CLIENT_PAUSE_LOOK: Duration = Duration::from_millis(20);
/// The least time Keep watch's `node.pause` gives its look at the tunnel's
/// node (one Status on the socket file, answered in milliseconds), however
/// little of its budget is left.
const CLIENT_PAUSE_PROBE_LEAST: Duration = Duration::from_millis(100);
/// Keep watch's `node.pause`: a send was still under way at the end of
/// its budget.
const CLIENT_PAUSE_SENDING: &str = "A message was still being sent when Raven went to the \
                                    background. Raven shows how it went when it opens again.";
/// Keep watch's `node.pause`: other work (the watcher's look, the pictures
/// pass, a call) was still under way at the end of its budget.
const CLIENT_PAUSE_BUSY: &str = "Raven had not finished its work when it went to the \
                                 background. It goes on when Raven opens again.";
/// The longest `events.wait` (speed design M9), in ms: below
/// [`WATCH_IDLE_STOP`], so a caller that waits again at once keeps the
/// watcher running.
pub(crate) const EVENTS_WAIT_MAX_MS: u64 = 25_000;
const STOP_WAIT: Duration = Duration::from_secs(3);
const STOP_POLL: Duration = Duration::from_millis(100);
const STOP_PING: Duration = Duration::from_millis(500);
/// Overrides where the app finds raven-node (an addition of the engine; the
/// CLI has no such variable).
pub const NODE_PROGRAM_ENV: &str = "RAVEN_NODE_BIN";
/// The listen address of a node the app starts while receiving is off: this
/// computer only, any free port.
const LOOPBACK_LISTEN: &str = "127.0.0.1:0";
/// The login services Raven's installers set up.
const LAUNCH_AGENT: &str = "Library/LaunchAgents/com.raven.raven-node.plist";
const SYSTEMD_UNIT: &str = "systemd/user/raven-node.service";
const SCHEDULED_TASK: &str = "RavenNodeBridge";

/// Where raven-node stands, from its own Status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Listening on the network.
    Listening,
    /// Listening on a loopback address: friends can't reach it.
    LocalOnly,
    /// Running, with its listener down (a busy port, an address no longer
    /// on this computer, `raven lan off`, or outbound only).
    SendOnly,
    NotRunning,
    /// Something owns the profile's endpoint but does not answer sensibly.
    NotAnswering,
}

impl Reach {
    fn word(self) -> &'static str {
        match self {
            Reach::Listening => "listening",
            Reach::LocalOnly => "local_only",
            Reach::SendOnly => "send_only",
            Reach::NotRunning => "not_running",
            Reach::NotAnswering => "not_answering",
        }
    }
}

/// One Status answer.
#[derive(Debug, Clone)]
pub(crate) struct Probe {
    pub reach: Reach,
    /// Why it does not receive ([`Reach::SendOnly`]), when the CLI can tell:
    /// `addr_not_here`, `port_in_use` or `lan_off`.
    pub not_receiving: Option<&'static str>,
    pub pid: Option<u32>,
    /// Where its listener is bound, while it receives.
    pub listen: Option<String>,
    pub last_paths: Vec<ContactPath>,
    /// The transports of the relays its p2p host uses (`tcp`, `quic`,
    /// `wss`, `wss-proxy`).
    pub relay_paths: Vec<String>,
    /// Lock v2 holds it (`Status.locked`; absent from a node whose gate is
    /// shut, or an older one).
    pub locked: Option<bool>,
}

impl Probe {
    /// A node holds the profile's endpoint (answering or not).
    pub(crate) fn running(&self) -> bool {
        self.reach != Reach::NotRunning
    }

    fn answered(&self) -> bool {
        !matches!(self.reach, Reach::NotRunning | Reach::NotAnswering)
    }
}

/// The CLI's reading of a Status answer (cli.rs `classify_node_reach`,
/// through the engine bridge), with a node that receives split by where it
/// listens: a listener bound to an address that has left this computer
/// receives nothing, however up it says it is (`raven status` says
/// `addr_not_here`, as the terminal app does).
pub(crate) fn probe_of(status: &Result<IpcResponse, String>) -> Probe {
    probe_of_here(status, raven_core::netifs::is_on_this_computer)
}

/// [`probe_of`] where `here` says whether an address is one of this
/// computer's own (None: can't be told).
pub(crate) fn probe_of_here(
    status: &Result<IpcResponse, String>,
    here: impl Fn(std::net::IpAddr) -> Option<bool>,
) -> Probe {
    let (reach, not_receiving) = match bridge::node_reach_here(status, here) {
        NodeReach::Receiving => (Reach::Listening, None),
        NodeReach::LocalOnly => (Reach::LocalOnly, None),
        NodeReach::SendOnly(why) => (
            Reach::SendOnly,
            why.map(|why| match why {
                NotReceiving::AddrNotHere => "addr_not_here",
                NotReceiving::PortInUse => "port_in_use",
                NotReceiving::LanOff => "lan_off",
            }),
        ),
        NodeReach::NotRunning => (Reach::NotRunning, None),
        NodeReach::NotAnswering => (Reach::NotAnswering, None),
    };
    let locked = match status {
        Ok(IpcResponse::Status { locked, .. }) => *locked,
        _ => None,
    };
    let (pid, listen, last_paths, relay_paths) = match status {
        Ok(IpcResponse::Status {
            pid,
            lan_listen,
            last_paths,
            p2p,
            ..
        }) => (
            *pid,
            lan_listen
                .clone()
                .filter(|_| matches!(reach, Reach::Listening | Reach::LocalOnly)),
            last_paths.clone(),
            p2p.as_ref()
                .map_or_else(Vec::new, |i| i.relay_paths.clone()),
        ),
        _ => (None, None, Vec::new(), Vec::new()),
    };
    Probe {
        reach,
        not_receiving,
        pid,
        listen,
        last_paths,
        relay_paths,
        locked,
    }
}

/// The profile's raven-node now: one Status, [`PROBE_TIMEOUT`] at most.
pub(crate) fn probe(data_dir: &Path) -> Probe {
    probe_within(data_dir, PROBE_TIMEOUT)
}

/// [`probe`], waiting at most `wait` for the answer.
fn probe_within(data_dir: &Path, wait: Duration) -> Probe {
    probe_of(&bridge::ipc_request_timeout(
        data_dir,
        &IpcRequest::status(),
        wait,
    ))
}

/// What the engine remembers about the node.
#[derive(Debug, Default)]
pub(crate) struct NodeMemory {
    /// The pid of a node this app started, while that one still runs.
    pub started_by_app: Option<u32>,
    /// The last successful Status (wall ms).
    pub last_ok_ms: u64,
    /// What the last `node` event said, to send the next only on a change.
    last_said: Option<String>,
}

/// The watcher thread, as `events.poll` keeps it alive.
#[derive(Debug, Default)]
pub(crate) struct WatcherState {
    pub running: bool,
    pub last_poll: Option<Instant>,
    /// Keep watch's `node.pause` (the app goes to the background; the
    /// tunnel's node runs on): no watcher runs until `node.resume`. Set
    /// with the send queues locked (`Inner::pause_client`).
    pub client_paused: bool,
    /// The `seq` of the last Keep watch pause or resume that counted: the
    /// app's count of its trips to the background and back. A pause or a
    /// resume whose `seq` is not above it came late and changes nothing;
    /// the first that has one counts, whatever it is.
    pub client_seq: Option<u64>,
    /// How many Keep watch pauses and resumes counted (a late one does
    /// not), with a `seq` or without: a pause is over once another counted.
    pub trips: u64,
    /// When the budget of the pause that holds now ends: this engine's
    /// history writes meanwhile keep to it, and none starts in its last
    /// moments ([`pause_deadline`]; messages.rs `within_pause`).
    pub pause_until: Option<Instant>,
    /// The watcher's beats left that keep what a pause's last moments left
    /// in memory only (messages.rs `keep_what_the_pause_left`): set by a
    /// counted resume, and spent once nothing is left.
    pub keep_after_resume: u8,
    /// A unit test plays Keep watch's client engine ([`client_engine`]).
    #[cfg(test)]
    pub client_for_test: bool,
}

impl WatcherState {
    /// A Keep watch pause or resume numbered `seq` comes after a later one.
    fn came_late(&self, seq: Option<u64>) -> bool {
        matches!((seq, self.client_seq), (Some(seq), Some(last)) if seq <= last)
    }
}

/// The work of this engine on the profile's files: the threads that work on
/// their own, outside any call (a send's, messages.rs `send_job`, and the
/// pictures pass's), and the calls under way (engine.rs `dispatch`). Keep
/// watch's `node.pause` waits for each to end, or for a send to hold
/// nothing in the CLI's send ([`Inner::pause_client`]).
#[derive(Default)]
pub(crate) struct Workers(std::sync::Mutex<WorkerSet>);

#[derive(Default)]
struct WorkerSet {
    /// Spawned, and not yet at work ([`Workers::enter`]).
    starting: Vec<Work>,
    at_work: Vec<(std::thread::ThreadId, Work)>,
    /// How many calls counted so far ([`Workers::call`]), for the tests.
    #[cfg(test)]
    calls: usize,
}

/// What a worker of [`Workers`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Work {
    /// A send's thread.
    Send,
    /// The pictures pass's thread.
    Pictures,
    /// A call under way (engine.rs `counts_as_work`: all but the pause
    /// itself and those that open no file), or a pause's keep step.
    Call,
}

/// What [`Workers::busy`] found at work.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Busy {
    pub(crate) sends: usize,
    pub(crate) others: usize,
}

impl Busy {
    pub(crate) fn none(self) -> bool {
        self.sends == 0 && self.others == 0
    }
}

/// One worker's time at work: it counts until this is dropped.
pub(crate) struct WorkerTurn<'a> {
    workers: &'a Workers,
    id: std::thread::ThreadId,
    work: Work,
}

impl Workers {
    /// A worker's thread is about to be spawned: it counts from now on
    /// (`Self::enter` on that thread, or [`Self::not_started`]).
    pub(crate) fn starting(&self, work: Work) {
        lock(&self.0).starting.push(work);
    }

    /// The spawn [`Self::starting`] announced failed.
    pub(crate) fn not_started(&self, work: Work) {
        let mut set = lock(&self.0);
        if let Some(at) = set.starting.iter().position(|w| *w == work) {
            set.starting.swap_remove(at);
        }
    }

    /// First on a worker's thread: the calling thread is at work until the
    /// turn is dropped.
    pub(crate) fn enter(&self, work: Work) -> WorkerTurn<'_> {
        let id = std::thread::current().id();
        let mut set = lock(&self.0);
        if let Some(at) = set.starting.iter().position(|w| *w == work) {
            set.starting.swap_remove(at);
        }
        set.at_work.push((id, work));
        WorkerTurn {
            workers: self,
            id,
            work,
        }
    }

    /// A call on the calling thread: at work until the turn is dropped
    /// (nothing was announced).
    pub(crate) fn call(&self) -> WorkerTurn<'_> {
        let id = std::thread::current().id();
        let mut set = lock(&self.0);
        set.at_work.push((id, Work::Call));
        #[cfg(test)]
        {
            set.calls += 1;
        }
        drop(set);
        WorkerTurn {
            workers: self,
            id,
            work: Work::Call,
        }
    }

    /// How many calls counted so far.
    #[cfg(test)]
    pub(crate) fn calls(&self) -> usize {
        lock(&self.0).calls
    }

    /// The workers that are spawned or at work, less the sends that hold
    /// nothing in the CLI's send (they wait for Keep watch's pause to end,
    /// or look at their friend).
    pub(crate) fn busy(&self) -> Busy {
        let set = lock(&self.0);
        let at_work = set
            .at_work
            .iter()
            .filter(|(id, _)| !bridge::send_holds_nothing(*id))
            .map(|(_, work)| *work);
        let mut busy = Busy::default();
        for work in set.starting.iter().copied().chain(at_work) {
            match work {
                Work::Send => busy.sends += 1,
                Work::Pictures | Work::Call => busy.others += 1,
            }
        }
        busy
    }
}

impl Drop for WorkerTurn<'_> {
    fn drop(&mut self) {
        let mut set = lock(&self.workers.0);
        let turn = (self.id, self.work);
        if let Some(at) = set.at_work.iter().position(|w| *w == turn) {
            set.at_work.swap_remove(at);
        }
    }
}

/// The profile's node runs in another program of this app, which this
/// engine may neither start nor stop: on iOS with Keep watch, the app's
/// tunnel (`RAVEN_NODE_MODE=external`, embedded.rs). The app starts and
/// stops it through the tunnel; the engine is its client. A debug lab
/// build stands in for it on a desktop with [`NODE_ELSEWHERE_LAB`]
/// (tests/embedded.rs, the Keep watch scenario).
pub(crate) fn node_elsewhere() -> bool {
    (cfg!(target_os = "ios") || raven_core::pair_init::lab_switch(NODE_ELSEWHERE_LAB))
        && !embedded_mode()
}

/// Whether this engine's node answers other programs too: the engine in
/// the app's tunnel, whose node serves the profile's socket file
/// (`RAVEN_NODE_SERVES_SOCKET=1`, embedded.rs) and whose client the app is.
pub(crate) fn serves_others() -> bool {
    #[cfg(feature = "embedded-node")]
    {
        crate::embedded::serves_socket()
    }
    #[cfg(not(feature = "embedded-node"))]
    {
        false
    }
}

/// `RAVEN_LAB_NODE_ELSEWHERE=1` (debug builds with `RAVEN_LAB_TEST_A=1`
/// only; a release build reads neither): this desktop engine acts as the
/// iPhone app's does with Keep watch on ([`node_elsewhere`]).
pub const NODE_ELSEWHERE_LAB: &str = "RAVEN_LAB_NODE_ELSEWHERE";

/// Why a start was refused while [`node_elsewhere`]: the app's tunnel has
/// not started the node (or not yet).
pub(crate) const ELSEWHERE_TEXT: &str =
    "raven-node runs in Keep watch on this device, and Keep watch does not run it now";

/// The CLI's own start (ash's ext.rs: a send, a retry, `raven listen`'s)
/// in an engine whose node Keep watch runs ([`node_elsewhere`]): the
/// tunnel's node is used while it runs, else the start refuses with
/// [`ELSEWHERE_TEXT`] (a send then waits: `explain::held_back`). It never
/// starts a program, removes the profile's socket file or tries its lock,
/// which a tunnel's node that starts again may hold by then.
struct Elsewhere;

impl bridge::EmbeddedNode for Elsewhere {
    fn running(&self, data_dir: &Path) -> bool {
        probe(data_dir).running()
    }

    fn start(&self, _data_dir: &Path, _listen: &str) -> Result<(), String> {
        Err(ELSEWHERE_TEXT.to_owned())
    }

    fn in_process(&self) -> bool {
        false
    }
}

static ELSEWHERE: Elsewhere = Elsewhere;

/// How many of the watcher's beats after a resume keep what the pause's
/// last moments left, while something is left (`keep_after_resume`).
const KEEP_AFTER_RESUME_BEATS: u8 = 30;

/// The longest a watcher's beat waits for a lock of the profile in its look
/// (a pause that comes meanwhile waits for the beat within its budget).
const BEAT_LOCK_WAIT: Duration = Duration::from_secs(2);

/// Why a send waits while Keep watch's pause holds this engine
/// ([`Inner::pause_client`]): the app is in the background.
pub(crate) const CLIENT_PAUSED_TEXT: &str =
    "PAUSED: Raven is in the background; Keep watch goes on, and this app sends again when it \
     is opened";

/// Points the CLI's starts in this process at [`Elsewhere`] (engine.rs,
/// when [`node_elsewhere`]). IPC still goes to the profile's socket file:
/// nothing here makes it in-process only. The send path's notes go into
/// `data_dir`'s service log ([`client_send_note`]).
pub(crate) fn install_elsewhere(data_dir: Option<&Path>) {
    bridge::set_embedded_node(&ELSEWHERE);
    #[cfg(feature = "embedded-node")]
    if let Some(dir) = data_dir {
        *CLIENT_NOTES.write().unwrap_or_else(|e| e.into_inner()) = Some(dir.to_path_buf());
        bridge::set_send_note_sink(client_send_note);
    }
    #[cfg(not(feature = "embedded-node"))]
    let _ = data_dir;
}

/// The profile whose service log takes this engine's send notes while it
/// is the client of the tunnel's node ([`node_elsewhere`]): one profile per
/// app process, as on iOS (the engine made last sets it).
#[cfg(feature = "embedded-node")]
static CLIENT_NOTES: std::sync::RwLock<Option<std::path::PathBuf>> = std::sync::RwLock::new(None);

/// One note of the send path (the engine's own and ash's) of an engine that
/// is the client of the tunnel's node: into the profile's service log, as
/// the app's (raven-node `client_send_note`), since the node's own log is
/// the tunnel's and an iPhone app keeps no stdout or stderr.
#[cfg(feature = "embedded-node")]
pub(crate) fn client_send_note(peer: &[u8; 32], line: &str) {
    let dir = CLIENT_NOTES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(dir) = dir {
        raven_node::embedded::client_send_note(&dir, peer, line);
    }
}

/// Whether this engine runs its node inside the app (embedded.rs).
pub(crate) fn embedded_mode() -> bool {
    #[cfg(feature = "embedded-node")]
    {
        crate::embedded::mode_on()
    }
    #[cfg(not(feature = "embedded-node"))]
    {
        false
    }
}

/// The raven-node program a start runs: `RAVEN_NODE_BIN` when set, else
/// next to this program, else the CLI's lookup (next to this program, or
/// `raven-node` on PATH when this program's path is unknown).
pub(crate) fn node_program() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os(NODE_PROGRAM_ENV).filter(|p| !p.is_empty()) {
        let p = PathBuf::from(p);
        return if p.is_file() {
            Ok(p)
        } else {
            Err(format!(
                "{NODE_PROGRAM_ENV} names {}, which is missing: build or install raven-node there",
                p.display()
            ))
        };
    }
    let name = if cfg!(windows) {
        "raven-node.exe"
    } else {
        "raven-node"
    };
    if let Some(next_to_us) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)))
        .filter(|p| p.is_file())
    {
        return Ok(next_to_us);
    }
    let cli = bridge::cli_node_program();
    if cli.components().count() > 1 && !cli.is_file() && !cli.with_extension("exe").is_file() {
        return Err(format!(
            "raven-node is missing next to this program ({}): build or install raven-node next \
             to the app",
            cli.display()
        ));
    }
    Ok(cli)
}

impl Inner {
    /// The listen address for a node this app starts for the profile in
    /// `dir`: on the network while receiving is on (`RAVEN_SERVICE_LAN_LISTEN`
    /// when set, as for the CLI, else the profile's own port, as the CLI
    /// starts it), else this computer only.
    fn listen_for_start(&self, dir: &Path) -> String {
        if self.settings().receive {
            bridge::service_lan_listen_env()
                .unwrap_or_else(|| bridge::default_service_lan_listen_for(dir))
        } else {
            LOOPBACK_LISTEN.to_owned()
        }
    }

    /// API.md's `NodeStatus` for `p`; `starting` while this app starts one.
    pub(crate) fn status_value(&self, p: &Probe, starting: bool) -> Value {
        let (started_by_app, last_ok_ms) = {
            let mem = lock(&self.node);
            (
                p.pid.is_some() && mem.started_by_app == p.pid,
                mem.last_ok_ms,
            )
        };
        let listening = p.listen.clone();
        let receive = match &listening {
            Some(listen) => !bridge::listen_is_loopback(listen),
            None => (p.answered() || starting) && self.settings().receive,
        };
        let gate = |production: bool| if production { "on" } else { "preview" };
        // Every way a developer build's lab switch turned on in this
        // process (network.rs; never in a release build).
        let lab = crate::network::lab_ways();
        let mut v = json!({
            "running": p.running(),
            "started_by_app": started_by_app,
            "receive": receive,
            "last_ok_ms": last_ok_ms,
            "build": build_kind(),
            "carriers": {
                "lan": gate(raven_core::LAN_DIRECT_PRODUCTION_ENABLED),
                "internet": gate(raven_core::INTERNET_DIRECT_PRODUCTION_ENABLED),
                "p2p": gate(raven_core::P2P_PRODUCTION_ENABLED),
                "custody": gate(raven_core::custody_gate::FRIEND_CUSTODY_PRODUCTION_ENABLED),
                "nearby": gate(raven_core::NEARBY_PRODUCTION_ENABLED),
            },
            // Extra fields: the node's state in one word ("starting" while
            // this app starts it), and the carriers a developer build's lab
            // switch turned on in this process (never in a release).
            "state": if starting { "starting" } else { p.reach.word() },
            "lab": lab,
            // The `RAVEN_LAB_*` variables this engine sees (names only),
            // which a raven-node it starts inherits (none in a release).
            "lab_switches": crate::network::lab_switches_seen(),
        });
        if let Some(pid) = p.pid {
            v["pid"] = pid.into();
        }
        if let Some(listen) = listening {
            v["listening"] = listen.into();
        }
        if let Some(why) = p.not_receiving {
            // An extra field: why a running node does not receive.
            v["not_receiving"] = why.into();
        }
        if let Some(ip) = raven_core::route_memory::egress_addrs().0 {
            v["address"] = ip.to_string().into();
        }
        // Extra fields of the embedded node (the iOS app): it runs inside
        // the app; `paused` while the app is in the background,
        // `mail_check` while a background mail check runs, and `background`
        // while the small node that keeps Bluetooth nearby runs (paused all
        // the same).
        #[cfg(feature = "embedded-node")]
        if embedded_mode() {
            v["embedded"] = true.into();
            let word = crate::embedded::state_word();
            if !starting && matches!(word, "paused" | "mail_check" | "background") {
                v["state"] = word.into();
            }
            v["paused"] = matches!(word, "paused" | "background").into();
        }
        v
    }

    /// Notes a Status: Lock v2 as the node says it (a lock or an unlock
    /// made elsewhere counts: [`Inner::note_locked`]), the heartbeat
    /// (`status_ok`) when it answered, a node this app started that is
    /// gone, and a `node` event when what the app shows changed.
    pub(crate) fn note_probe(&self, p: &Probe, starting: bool) -> Value {
        if let Some(locked) = p.locked {
            self.note_locked(locked);
        }
        {
            let mut mem = lock(&self.node);
            if p.answered() {
                mem.last_ok_ms = now_ms();
            }
            if mem.started_by_app.is_some() && mem.started_by_app != p.pid && p.answered() {
                mem.started_by_app = None;
            }
            if !p.running() {
                mem.started_by_app = None;
            }
        }
        if p.answered() {
            self.emit("status_ok", json!({}));
        }
        let status = self.status_value(p, starting);
        let said = format!(
            "{}|{}|{:?}|{:?}|{}|{}",
            status["running"],
            status["state"],
            p.pid,
            p.listen,
            status["receive"],
            status["started_by_app"]
        );
        let changed = {
            let mut mem = lock(&self.node);
            let changed = mem.last_said.as_deref() != Some(said.as_str());
            mem.last_said = Some(said);
            changed
        };
        if changed {
            self.emit("node", json!({"status": status.clone()}));
        }
        status
    }

    pub(crate) fn node_status_op(&self) -> OpResult {
        let dir = self.data_dir()?;
        Ok(self.note_probe(&probe(dir), false))
    }

    /// Starts the profile's node unless one answers; the caller holds the
    /// node gate. Refused before the identity exists (`raven-node service`
    /// would make one itself); while Lock v2 holds the profile the
    /// identity is not loaded for it, its record answers (the node then
    /// starts as its own rule says). Err is the start's own text.
    fn ensure_node_locked(&self) -> Result<Probe, String> {
        if self.locked() {
            if !self.identity_on_record() {
                return Err("this profile has no Raven identity yet".into());
            }
        } else {
            self.identity().map_err(|e| e.detail)?;
        }
        let dir = self.data_dir().map_err(|e| e.detail)?.to_path_buf();
        let before = probe(&dir);
        if before.running() {
            return Ok(before);
        }
        if vault_needs_passphrase_file(&dir) {
            return Err(format!(
                "raven-node {}: it runs without a terminal",
                explain::PASSPHRASE_MARK
            ));
        }
        // Keep watch: the app's tunnel runs it; nothing here may start one
        // (an iOS app starts no program, and a second node would take the
        // profile's lock from the tunnel's).
        if node_elsewhere() {
            return Err(ELSEWHERE_TEXT.into());
        }
        // Embedded: the CLI's start runs the node in this process (the
        // hook embedded.rs installed); no program is looked for.
        let program = if embedded_mode() {
            PathBuf::from("raven-node")
        } else {
            node_program()?
        };
        let listen = self.listen_for_start(&dir);
        self.note_probe(&before, true);
        let started = bridge::ensure_node(&dir, &program, &listen, &self.node_slot);
        let after = probe(&dir);
        if let Ok(Some(pid)) = started {
            if after.pid == Some(pid) {
                lock(&self.node).started_by_app = Some(pid);
            }
        }
        self.note_probe(&after, false);
        started.map(|_| after)
    }

    /// The start a send makes before it dials (under the node gate, so it
    /// never races `node.start`). The app's own full node already running
    /// (the iPhone app in the front) needs no start: the send goes at once,
    /// without waiting for the gate a mail check or a start holds (audit
    /// T9: every send waited for the 20 s mail check on opening).
    pub(crate) fn ensure_node_for_send(&self) -> Result<(), String> {
        // Keep watch's pause (the app in the background): no send starts
        // in this engine until the resume; it waits, as one does while the
        // app's own node is paused (`explain::held_back`).
        if self.client_paused() {
            return Err(CLIENT_PAUSED_TEXT.to_owned());
        }
        if self.full_node_runs_here() {
            self.after_node_start();
            return Ok(());
        }
        let started = {
            let _gate = lock(&self.node_gate);
            self.ensure_node_locked().map(|_| ())
        };
        self.after_node_start();
        started
    }

    /// A raven-node that just started seals a release build's profile at
    /// its own start: the at-rest key is loaded now if this process lacks
    /// it (outside the node gate; profile.rs).
    fn after_node_start(&self) {
        // Nothing loads while Lock v2 holds the profile.
        if self.locked() {
            return;
        }
        if let Ok(dir) = self.data_dir() {
            if bridge::at_rest_key_missing(dir) {
                let _ = self.open_as(KeyLoad::Now);
            }
        }
    }

    pub(crate) fn node_start(&self) -> OpResult {
        if !self.locked() {
            self.identity()?;
        }
        // `raven lock` stopped this profile (Lock now v1, PP.15): refused as
        // locked before anything looks for raven-node, probes for one or
        // starts one, so every system says the same. The CLI's start refuses
        // it too, but only after the program was found and no node answered
        // (on Windows the app could say "not running" instead).
        if raven_core::privacy::lock_state(self.data_dir()?).locked_by_user {
            return Err(start_error(bridge::LOCKED_TEXT));
        }
        // Keep watch's pause holds this engine's own work until
        // `node.resume` (as the embedded node's pause refuses a start).
        if self.client_paused() {
            return Err(start_error(CLIENT_PAUSED_TEXT));
        }
        let started = {
            let _gate = lock(&self.node_gate);
            self.ensure_node_locked()
        };
        self.after_node_start();
        match started {
            Ok(after) => {
                // Sends held back while it was paused go now (or wait on
                // for the unlock).
                self.release_held_sends();
                Ok(self.status_value(&after, false))
            }
            Err(why) => Err(start_error(&why)),
        }
    }

    /// Stops this profile's node as the stop rules allow. What happened is
    /// in the extra field `stop`: `stopped`, `still_running`, `advice` (with
    /// how to stop it by hand in `note`), `managed` (a login service runs
    /// it), `not_running` or `failed`.
    pub(crate) fn node_stop(&self) -> OpResult {
        let dir = self.data_dir()?.to_path_buf();
        let _gate = lock(&self.node_gate);
        // In the app: stopped in process (its pid is the app's own: never
        // a signal).
        #[cfg(feature = "embedded-node")]
        if embedded_mode() {
            let was = crate::embedded::stop();
            let after = probe(&dir);
            let mut status = self.note_probe(&after, false);
            status["stop"] = if was { "stopped" } else { "not_running" }.into();
            return Ok(status);
        }
        let now = probe(&dir);
        let started_by_app = lock(&self.node).started_by_app;
        let managed = detect_managed();
        let plan = stop_plan(
            cfg!(windows),
            managed.is_some(),
            now.running(),
            now.pid,
            started_by_app,
        );
        let (word, note) = match plan {
            StopPlan::Terminate(pid) => match terminate(pid) {
                Ok(()) => wait_stopped(&dir),
                Err(e) => ("failed", e.to_string()),
            },
            StopPlan::TaskKill(pid) => match task_kill(pid) {
                Ok(()) => wait_stopped(&dir),
                Err(e) => ("failed", e.to_string()),
            },
            StopPlan::Advise(pid) => ("advice", bridge::profile_stop_advice(&dir, pid)),
            StopPlan::Managed if managed == Some(Managed::KeepWatch) && !now.running() => (
                "not_running",
                "Keep watch runs Raven on this device, and it does not run now.".to_owned(),
            ),
            StopPlan::Managed if managed == Some(Managed::KeepWatch) => (
                "managed",
                "Keep watch runs Raven on this device; it was left running. Turn Keep watch \
                 off to stop it."
                    .to_owned(),
            ),
            StopPlan::Managed => (
                "managed",
                "Raven's background program runs as a login service, which would start it \
                 again; it was left running."
                    .to_owned(),
            ),
            StopPlan::NotRunning => ("not_running", String::new()),
        };
        let after = probe(&dir);
        let mut status = self.note_probe(&after, false);
        status["stop"] = word.into();
        if !note.is_empty() {
            status["note"] = note.into();
        }
        Ok(status)
    }

    /// `node.pause` (the app goes to the background; embedded node only):
    /// the node stops cleanly (listeners closed, Tor's circuits gone) and
    /// stays stopped until `node.resume`; a `node.start` meanwhile is
    /// refused, and a send is held back until the resume (messages.rs
    /// `release_held_sends`). Extra field `was_running`.
    ///
    /// With Keep watch the tunnel's node runs on and only this engine's own
    /// work pauses ([`Self::pause_client`], within `budget_ms`, numbered by
    /// `seq`; no other engine reads either).
    pub(crate) fn node_pause(&self, args: &Args) -> OpResult {
        let keep = match args.opt_str("nearby")? {
            None | Some("stop") => false,
            Some("keep") => true,
            Some(other) => {
                return Err(ApiError::bad_request(format!(
                    "node.pause nearby must be \"keep\" or \"stop\", not {other:?}"
                )))
            }
        };
        let dir = self.data_dir()?.to_path_buf();
        if node_elsewhere() {
            let budget = match args.opt_u64("budget_ms")? {
                None => CLIENT_PAUSE_BUDGET,
                Some(ms) if ms <= CLIENT_PAUSE_MOST_MS => Duration::from_millis(ms),
                Some(_) => {
                    return Err(ApiError::bad_request(format!(
                        "\"budget_ms\" must be at most {CLIENT_PAUSE_MOST_MS}"
                    )))
                }
            };
            let seq = args.opt_u64("seq")?;
            return Ok(self.pause_client(&dir, budget, seq));
        }
        #[cfg(feature = "embedded-node")]
        if embedded_mode() {
            let listen = self.listen_for_start(&dir);
            let (was, kept) = {
                let _gate = lock(&self.node_gate);
                if keep {
                    match crate::embedded::pause_keeping_nearby(&dir, &listen) {
                        Ok(was) => (was, Ok(())),
                        // Paused all the same: the background node did not
                        // start (the full node may still be finishing).
                        Err(why) => (true, Err(why)),
                    }
                } else {
                    (crate::embedded::pause(&dir), Ok(()))
                }
            };
            // iOS may suspend the app now and end it later: no send that
            // has not gone lives only in this engine's memory.
            self.keep_unfinished_sends();
            let after = probe(&dir);
            let mut status = self.note_probe(&after, false);
            status["was_running"] = was.into();
            status["nearby"] = if keep && kept.is_ok() {
                "kept"
            } else {
                "stopped"
            }
            .into();
            if let Err(why) = kept {
                status["note"] = format!(
                    "Bluetooth nearby stopped while Raven is in the background: the background \
                     node did not start ({why})"
                )
                .into();
            }
            return Ok(status);
        }
        let _ = (dir, keep);
        Err(embedded_only_op("node.pause"))
    }

    /// `node.resume` (the app is open again): the pause ends and the node
    /// starts as `node.start` starts it (with Keep watch: is looked for).
    pub(crate) fn node_resume(&self, args: &Args) -> OpResult {
        // Keep watch: this engine's own work goes on (the sends that wait
        // in the CLI's send, the watcher at the next poll, the held sends
        // now) and the tunnel's node is looked for as `node.start` looks
        // for it. A pause under way ends its waits.
        if node_elsewhere() {
            let seq = args.opt_u64("seq")?;
            if !self.resume_client(seq) {
                // A later pause came first: the app is away again.
                let mut status = self.node_status_op()?;
                status["stale"] = true.into();
                return Ok(status);
            }
            return self.node_start();
        }
        #[cfg(feature = "embedded-node")]
        if embedded_mode() {
            crate::embedded::end_pause();
            return self.node_start();
        }
        Err(embedded_only_op("node.resume"))
    }

    /// Keep watch's resume of this engine's own work ([`Self::node_resume`]):
    /// the pause's marks end, under one guard, and the sends that wait in
    /// the CLI's send go on. `false`: it came late (a later pause came
    /// first) and changed nothing.
    pub(crate) fn resume_client(&self, seq: Option<u64>) -> bool {
        let mut w = lock(&self.watcher);
        if w.came_late(seq) {
            return false;
        }
        if seq.is_some() {
            w.client_seq = seq;
        }
        w.trips += 1;
        w.pause_until = None;
        w.keep_after_resume = KEEP_AFTER_RESUME_BEATS;
        // Both marks under one guard, as the pause sets them: no send is
        // ever held by one of them alone.
        w.client_paused = false;
        if let Ok(dir) = self.data_dir() {
            bridge::resume_sends(dir);
        }
        true
    }

    /// `mail.check {budget_ms?}` (iOS background refresh, and the app in
    /// the front; embedded node only): one custody fetch from the friends
    /// who hold this profile's mail, waited for at most `budget_ms`
    /// (default 25 s, at most 28 s). A paused or stopped node is not
    /// resumed: a small node (no listener, no Tor) runs for the check and
    /// is stopped again. A small node's dials are cut at the budget; a
    /// running full node's keep their own deadlines, and what its fetch
    /// brings after the answer shows through `events.poll` (raven-node
    /// `embedded::check_mail`).
    pub(crate) fn mail_check(&self, args: &Args) -> OpResult {
        let budget_ms = args.opt_u64("budget_ms")?.unwrap_or(25_000);
        #[cfg(feature = "embedded-node")]
        if embedded_mode() {
            self.identity()?;
            let dir = self.data_dir()?.to_path_buf();
            if raven_core::erase::in_progress(&dir)
                || raven_core::privacy::lock_state(&dir).locked_by_user
            {
                return Err(ApiError::new(
                    code::PROFILE_LOCKED,
                    "Raven is locked. Open Raven and unlock it to get new messages.",
                    "mail.check: the profile is locked or being erased",
                ));
            }
            let max = crate::embedded::MAIL_CHECK_MAX_BUDGET;
            let budget = Duration::from_millis(budget_ms).clamp(Duration::from_secs(1), max);
            let listen = self.listen_for_start(&dir);
            // A node that runs is only asked for a fetch pass: nothing to
            // start, so no node gate (a send or a pause meanwhile waits for
            // nothing; audit T9). Else under the gate: a small node may
            // start for the check.
            let checked = match crate::embedded::check_mail_if_running(&dir, &listen, budget) {
                Ok(Some(done)) => Ok(done),
                Ok(None) => {
                    let _gate = lock(&self.node_gate);
                    crate::embedded::check_mail(&dir, &listen, budget)
                }
                Err(why) => Err(why),
            };
            let r = checked.map_err(|why| {
                ApiError::new(
                    code::NODE_NOT_RUNNING,
                    "Raven could not check for messages now. It tries again later.",
                    why,
                )
            })?;
            // What came in shows at once (the watcher would see it at its
            // next beat, which a background refresh may not get).
            let _ = self.refresh(Duration::from_millis(900));
            return Ok(json!({
                "custody": if r.custody_live { "on" } else { "off" },
                "started_node": r.started_node,
                "completed": r.completed,
                "new_messages": r.messages,
                "elapsed_ms": r.elapsed.as_millis() as u64,
                "names": mail_friend_names(&dir),
            }));
        }
        let _ = budget_ms;
        Err(embedded_only_op("mail.check"))
    }

    /// `network.path {type}` (embedded node only): the kind of network the
    /// device uses now, as the iOS app's `NWPathMonitor` reports it (`wifi`,
    /// `wired`, `cellular`, `other`, `offline`, `unknown`). The node keeps
    /// Tor off on `cellular` while the setting `tor_wifi_only` is on, and
    /// at every report it looks at the device's networks again: what
    /// changed is acted on as any network change is (what waits is tried
    /// again, what failed on the old network is forgotten, Tor starts over
    /// on stale paths). Extra field `changed` (the kind).
    pub(crate) fn network_path(&self, args: &Args) -> OpResult {
        let word = args.str("type")?;
        let kind = raven_core::net_path::PathKind::parse(word).ok_or_else(|| {
            ApiError::bad_request(
                "\"type\" must be wifi, wired, cellular, other, offline or unknown",
            )
        })?;
        // With Keep watch the kind is this engine's own (a typing warm-up
        // asks it: warm.rs); the tunnel's node is in another process, and
        // the tunnel tells it nothing yet.
        if !embedded_mode() && !node_elsewhere() {
            return Err(embedded_only_op("network.path"));
        }
        let changed = raven_core::net_path::set(kind);
        // The node looks at the network now, changed kind or not (Wi-Fi to
        // another Wi-Fi keeps the kind): on iOS nothing else tells it that
        // the network changed (raven-node netwatch).
        #[cfg(feature = "embedded-node")]
        if embedded_mode() {
            crate::embedded::network_reported();
        }
        Ok(json!({"path": kind.word(), "changed": changed}))
    }

    /// `events.poll`: never blocks. Keeps the watcher running (it stops
    /// after half a minute without a poll; it also sees an unlock made
    /// elsewhere). While Lock v2 holds the profile: no events and the extra
    /// field `locked: true` (events.rs).
    pub(crate) fn events_poll(&self, args: &Args) -> OpResult {
        let after = args.opt_u64("after_seq")?.unwrap_or(0);
        self.ensure_watcher();
        Ok(batch_json(self.events.poll(after)))
    }

    /// `events.wait {after_seq, timeout_ms?}` (speed design M9): what
    /// `events.poll` answers, but while there is nothing new it waits up to
    /// `timeout_ms` (at most and by default [`EVENTS_WAIT_MAX_MS`]) and
    /// answers as soon as an event comes. Only the calling thread waits.
    /// Events already there, a reset and a lock are answered at once, as
    /// by a poll. Keeps the watcher running, as a poll does.
    pub(crate) fn events_wait(&self, args: &Args) -> OpResult {
        let after = args.opt_u64("after_seq")?.unwrap_or(0);
        let timeout_ms = args.opt_u64("timeout_ms")?.unwrap_or(EVENTS_WAIT_MAX_MS);
        if timeout_ms > EVENTS_WAIT_MAX_MS {
            return Err(ApiError::bad_request(format!(
                "\"timeout_ms\" must be at most {EVENTS_WAIT_MAX_MS}"
            )));
        }
        self.ensure_watcher();
        let batch = self.events.wait(after, Duration::from_millis(timeout_ms));
        Ok(batch_json(batch))
    }

    fn ensure_watcher(&self) {
        let mut w = lock(&self.watcher);
        w.last_poll = Some(Instant::now());
        // Keep watch's pause: the watcher starts again at `node.resume`.
        if w.running || w.client_paused {
            return;
        }
        let me = self.me.clone();
        if std::thread::Builder::new()
            .name("raven-client-watcher".into())
            .spawn(move || watch(me))
            .is_ok()
        {
            w.running = true;
        }
    }

    /// Keep watch's pause holds this engine's own work (`node.pause` in
    /// the client engine, until `node.resume`).
    pub(crate) fn client_paused(&self) -> bool {
        client_engine(self) && lock(&self.watcher).client_paused
    }

    /// Keep watch's `node.pause` (the app goes to the background): the
    /// tunnel's node runs on, as this engine may not stop it; this engine's
    /// own work stops, so that iOS suspends the app with nothing of it
    /// halfway through the profile's files. They lie in the app group's
    /// folder the tunnel's process shares, and iOS ends an app it suspends
    /// while it holds a lock there (0xdead10cc).
    ///
    /// Until `node.resume` no send of this engine starts (`paused_here`;
    /// held back, kept as not sent), none is let go from the held ones, a
    /// send under way waits in the CLI's send after its look at the friend
    /// and before its next store work (`bridge::pause_sends`), no pictures
    /// pass starts and no watcher runs. Within `budget` in all: the
    /// watcher's beat under way ends, the sends that have not gone are kept
    /// on disk, and this engine's own work ([`Workers`]: its threads and
    /// the calls under way) ends or holds nothing. The status as
    /// `node.pause` answers it, with `was_running` (the tunnel's node, as
    /// it answered first), `nearby: "stopped"` (no background node here)
    /// and a `note` when work was still under way at the end of the budget.
    ///
    /// `seq` (the app's count of its trips to the background and back): a
    /// pause whose `seq` is not above the last pause's or resume's came
    /// after a later resume, and changes nothing (`stale: true`). A resume
    /// or a newer pause meanwhile (with a `seq` or without) ends the waits
    /// and the keep step: the app is open again, or the newer pause waits
    /// and keeps on its own.
    pub(crate) fn pause_client(&self, dir: &Path, budget: Duration, seq: Option<u64>) -> Value {
        let until = Instant::now() + budget;
        let trip = {
            // With the queues locked: a release of held sends either went
            // before (its sends are workers by now) or sees the pause.
            let queues = lock(&self.send_queues);
            let mut w = lock(&self.watcher);
            if w.came_late(seq) {
                drop(w);
                drop(queues);
                let mut status = self.note_probe(&probe(dir), false);
                status["stale"] = true.into();
                return status;
            }
            if seq.is_some() {
                w.client_seq = seq;
            }
            w.trips += 1;
            w.client_paused = true;
            w.pause_until = Some(until);
            w.last_poll = None;
            // The CLI's sends wait with this mark, set under the same guard
            // as `node.resume` ends both.
            bridge::pause_sends(dir);
            w.trips
        };
        // A question on the socket file, no file of the profile opened.
        let left = until.saturating_duration_since(Instant::now());
        let before = probe_within(dir, left.clamp(CLIENT_PAUSE_PROBE_LEAST, PROBE_TIMEOUT));
        // This pause is over once a resume or a newer pause came.
        let over = || {
            let w = lock(&self.watcher);
            !w.client_paused || w.trips != trip
        };
        let beat_ended = wait_until(until, || {
            over()
                || !matches!(
                    self.beat.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                )
        });
        // A send that has not gone is kept on disk now, while the app still
        // has time (iOS may end a suspended app at will): one kept at its
        // intake is not written again. Not past the budget, its lock waits
        // included; a newer pause waits for it as for a call.
        if !over() {
            let _keeping = self.workers.call();
            self.keep_unfinished_sends_until(until, &over);
        }
        let mut busy = Busy::default();
        let work_ended = wait_until(until, || {
            busy = self.workers.busy();
            over() || busy.none()
        });
        let mut status = self.note_probe(&before, false);
        status["was_running"] = before.running().into();
        status["nearby"] = "stopped".into();
        // A resume meanwhile: the app is open again, and nothing waits for
        // its next opening (or a newer pause says what does).
        if !over() {
            if !work_ended && busy.sends > 0 {
                status["note"] = CLIENT_PAUSE_SENDING.into();
            } else if !(beat_ended && work_ended) {
                status["note"] = CLIENT_PAUSE_BUSY.into();
            }
        }
        status
    }

    /// A beat of the watcher after Keep watch's resume: what the pause's last
    /// moments left in memory only is kept now
    /// ([`Inner::keep_what_the_pause_left`]), or tried again at the next
    /// beats while something is left, at most [`KEEP_AFTER_RESUME_BEATS`]
    /// beats after a resume (a newer resume counts again).
    pub(crate) fn keep_after_resume_beat(&self) {
        let tries = std::mem::take(&mut lock(&self.watcher).keep_after_resume);
        if tries > 0 && self.keep_what_the_pause_left() {
            let mut w = lock(&self.watcher);
            w.keep_after_resume = w.keep_after_resume.max(tries - 1);
        }
    }

    /// One beat of the watcher: the node's Status, then (once the identity
    /// is known) what changed in the profile.
    fn tick(&self) {
        let Ok(dir) = self.data_dir() else {
            return;
        };
        let p = probe(dir);
        self.note_probe(&p, false);
        // An unlock made elsewhere: the identity loads again here.
        self.reload_after_unlock();
        // Sends held back by a pause or a lock that ended (a resume or an
        // unlock seen only now) go again; whether Keep watch's node runs is
        // what this beat's probe said (no second question to it).
        self.release_held_sends_with(Some(p.running()));
        // The profile as an operation opens it (profile.rs): nothing is read
        // while it is closed (or locked: no identity then), and a key
        // raven-node's start made necessary is loaded. Keep watch's pause,
        // come during this beat, ends it here (it waits for the beat).
        if self.cached_identity().is_some() && !self.client_paused() && self.open().is_ok() {
            self.keep_after_resume_beat();
            // Rows written for nothing that could not go at once go now,
            // if the history's lock is free (a beat holds `beat`, which
            // Keep watch's pause waits for).
            self.drop_orphans(Duration::ZERO);
            if self.client_paused() {
                return;
            }
            // A pause that comes meanwhile waits for this beat: its look
            // at the profile waits for no lock long (the next beat looks
            // again).
            let _ = raven_core::paths::with_lock_deadline(Instant::now() + BEAT_LOCK_WAIT, || {
                self.refresh(Duration::from_millis(900))
            });
            if self.client_paused() {
                return;
            }
            self.refresh_groups();
            self.refresh_pictures();
        }
    }
}

/// Asks `done` every [`CLIENT_PAUSE_LOOK`] until it says yes or `until`
/// passes: whether it said yes (asked once more at `until`).
fn wait_until(until: Instant, mut done: impl FnMut() -> bool) -> bool {
    loop {
        if done() {
            return true;
        }
        let now = Instant::now();
        if now >= until {
            return false;
        }
        std::thread::sleep(CLIENT_PAUSE_LOOK.min(until - now));
    }
}

impl Inner {
    /// This profile's whole node runs in this process (embedded only; not
    /// a mail check's small node nor the background node).
    pub(crate) fn full_node_runs_here(&self) -> bool {
        #[cfg(feature = "embedded-node")]
        if embedded_mode() {
            return self
                .data_dir()
                .is_ok_and(crate::embedded::full_node_runs_for);
        }
        false
    }
}

/// `node.pause` holds this profile's own node (embedded only): a send
/// meanwhile is held back until `node.resume`.
pub(crate) fn paused_here(inner: &Inner) -> bool {
    // Keep watch's pause holds this engine's own sends (the tunnel's node
    // goes on with those it has).
    if client_engine(inner) {
        return lock(&inner.watcher).client_paused;
    }
    #[cfg(feature = "embedded-node")]
    if embedded_mode() {
        return inner.data_dir().is_ok_and(crate::embedded::paused_for);
    }
    let _ = inner;
    false
}

/// When the budget of Keep watch's pause that holds now ends (none without
/// one): a held send keeps itself on disk within it (messages.rs
/// `hold_send`), as the pause's own keep step does.
pub(crate) fn pause_deadline(inner: &Inner) -> Option<Instant> {
    if !client_engine(inner) {
        return None;
    }
    let w = lock(&inner.watcher);
    w.pause_until.filter(|_| w.client_paused)
}

/// Keep watch's client engine ([`node_elsewhere`]), or one a unit test
/// plays (`WatcherState::client_for_test`: the tests run with neither iOS
/// nor the lab switch).
fn client_engine(inner: &Inner) -> bool {
    #[cfg(test)]
    if lock(&inner.watcher).client_for_test {
        return true;
    }
    let _ = inner;
    node_elsewhere()
}

/// Keep watch runs this profile's node ([`node_elsewhere`]) and it is not
/// running now: a send meanwhile is held back until it runs again (the
/// watcher's look lets it go: `tick`). `node_runs`: whether it runs as a
/// probe made just now said (the watcher's beat), else (`None`) the node
/// is asked here (a ping on the socket file; none there answers at once).
pub(crate) fn waits_for_keep_watch_with(inner: &Inner, node_runs: Option<bool>) -> bool {
    node_elsewhere()
        && match node_runs {
            Some(runs) => !runs,
            None => inner.data_dir().is_ok_and(|dir| !probe(dir).running()),
        }
}

/// An `events.poll` or `events.wait` answer.
fn batch_json(batch: crate::events::Batch) -> Value {
    let mut v = json!({"seq": batch.seq, "events": batch.events, "reset": batch.reset});
    if batch.locked {
        v["locked"] = true.into();
    }
    v
}

/// The watcher: about once a second while someone polls.
fn watch(me: Weak<Inner>) {
    loop {
        {
            let Some(inner) = me.upgrade() else {
                return;
            };
            {
                let mut w = lock(&inner.watcher);
                if w.client_paused || w.last_poll.is_none_or(|at| at.elapsed() > WATCH_IDLE_STOP) {
                    w.running = false;
                    return;
                }
            }
            // One beat at a time under the gate Keep watch's pause waits on;
            // a pause that came meanwhile ends the watcher before the beat.
            let _beat = lock(&inner.beat);
            {
                let mut w = lock(&inner.watcher);
                if w.client_paused {
                    w.running = false;
                    return;
                }
            }
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.tick()));
        }
        std::thread::sleep(TICK);
    }
}

/// The names on this computer of the friends a mail check asks
/// (`bridge::mail_asked_keys`): API.md's `mail.check` `names`.
#[cfg(feature = "embedded-node")]
fn mail_friend_names(dir: &Path) -> Vec<String> {
    bridge::contact_names(dir, &bridge::mail_asked_keys(dir))
}

/// The refusal of what cannot be done while Keep watch's pause holds this
/// engine (the app is in the background), as `node.start`'s.
pub(crate) fn client_paused_error() -> ApiError {
    start_error(CLIENT_PAUSED_TEXT)
}

/// A start that did not happen, in the user's words: `raven lock` stopped
/// it (PROFILE_LOCKED: the app's Locked screen unlocks), else
/// NODE_NOT_RUNNING; the start's own text is the detail.
fn start_error(why: &str) -> ApiError {
    let plain = explain::explain_node_start(why);
    let code = if why.trim() == bridge::LOCKED_TEXT {
        code::PROFILE_LOCKED
    } else {
        code::NODE_NOT_RUNNING
    };
    ApiError::new(
        code,
        format!("{} {}", plain.headline, plain.next)
            .trim()
            .to_owned(),
        why,
    )
}

/// The answer of a lifecycle op the program's node does not have (it runs
/// in the app only: iOS, or `RAVEN_NODE_MODE=embedded`).
fn embedded_only_op(op: &str) -> ApiError {
    ApiError::new(
        code::NOT_AVAILABLE_YET,
        "This is for Raven's phone app, where Raven runs inside the app.",
        format!("{op} needs the embedded node (iOS, or RAVEN_NODE_MODE=embedded)"),
    )
}

/// How a stop is carried out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopPlan {
    /// SIGTERM to the pid this profile's own Status reports (Unix).
    Terminate(u32),
    /// `taskkill /F` (Windows): only a pid this app started that Status
    /// still reports.
    TaskKill(u32),
    /// Say how instead.
    Advise(Option<u32>),
    /// A login service runs it.
    Managed,
    NotRunning,
}

/// The stop rules (the terminal app's node.rs `stop_plan`).
pub(crate) fn stop_plan(
    windows: bool,
    managed: bool,
    running: bool,
    status_pid: Option<u32>,
    started_by_app: Option<u32>,
) -> StopPlan {
    if managed {
        return StopPlan::Managed;
    }
    if !running {
        return StopPlan::NotRunning;
    }
    match (windows, status_pid) {
        (false, Some(pid)) => StopPlan::Terminate(pid),
        (true, Some(pid)) if started_by_app == Some(pid) => StopPlan::TaskKill(pid),
        (_, pid) => StopPlan::Advise(pid),
    }
}

/// Pings until the node stops answering, [`STOP_WAIT`] at most.
fn wait_stopped(dir: &Path) -> (&'static str, String) {
    let deadline = Instant::now() + STOP_WAIT;
    loop {
        if !bridge::ipc_daemon_up_within(dir, STOP_PING) {
            return ("stopped", String::new());
        }
        if Instant::now() >= deadline {
            return (
                "still_running",
                "It was asked to stop and is still answering; it may need a few more seconds."
                    .into(),
            );
        }
        std::thread::sleep(STOP_POLL);
    }
}

#[cfg(unix)]
fn terminate(pid: u32) -> std::io::Result<()> {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGTERM: i32 = 15;
    let pid = match i32::try_from(pid) {
        Ok(pid) if pid > 0 => pid,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{pid} is not the id of a single process"),
            ))
        }
    };
    // SAFETY: kill(2) takes plain integers and touches no memory; `pid` is
    // positive, so it names one process, never a group.
    if unsafe { kill(pid, SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
fn terminate(pid: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("no graceful stop for process {pid} here"),
    ))
}

/// A Windows tool by absolute path (`%SystemRoot%\System32\<tool>`), never
/// a PATH lookup.
fn system_tool(tool: &str) -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("SystemRoot")?);
    root.is_absolute().then(|| root.join("System32").join(tool))
}

fn task_kill(pid: u32) -> std::io::Result<()> {
    let taskkill = system_tool("taskkill.exe").ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "SystemRoot is not set")
    })?;
    let status = Command::new(taskkill)
        .args(["/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "taskkill ended with {status}"
        )))
    }
}

/// A login service that runs raven-node: launchd, systemd or the task
/// scheduler would start it again after a stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Managed {
    LaunchAgent,
    SystemdUser,
    ScheduledTask,
    /// iOS: the app's Keep watch tunnel runs it ([`node_elsewhere`]); its
    /// pid is another program's of this app, never signalled.
    KeepWatch,
}

/// Whether Raven's installer set raven-node up to start at login, or (iOS)
/// Keep watch runs it. Read-only.
pub(crate) fn detect_managed() -> Option<Managed> {
    if node_elsewhere() {
        return Some(Managed::KeepWatch);
    }
    if cfg!(windows) {
        let schtasks = system_tool("schtasks.exe")?;
        let found = Command::new(schtasks)
            .args(["/Query", "/TN", SCHEDULED_TASK])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        return found.then_some(Managed::ScheduledTask);
    }
    let absolute = |var: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let home = absolute("HOME");
    let (file, kind) = if cfg!(target_os = "macos") {
        (home?.join(LAUNCH_AGENT), Managed::LaunchAgent)
    } else {
        let config = absolute("XDG_CONFIG_HOME").or_else(|| home.map(|h| h.join(".config")))?;
        (config.join(SYSTEMD_UNIT), Managed::SystemdUser)
    };
    file.is_file().then_some(kind)
}

/// A passphrase-vault profile (Unix without a system keychain) with no
/// passphrase file: raven-node, which has no terminal, can't unlock it.
/// What the profile's files record decides (`has_passphrase`: its keystore
/// marker or vault file), never the choice a new profile would get: a
/// profile whose keys are elsewhere (the debug build's lab `locked-file`
/// stores record no keystore) is never held back, and nothing is probed.
/// With Lock v2 live nothing is held back either: raven-node starts such a
/// profile locked (its `lock::start`, P6.40) and `lock.unlock` opens it, as
/// on the iPhone, whose vault never has a file.
#[cfg(all(unix, not(target_os = "macos")))]
fn vault_needs_passphrase_file(dir: &Path) -> bool {
    use raven_core::keystore_vault::PASSPHRASE_FILE_ENV;
    needs_passphrase_file(
        matches!(raven_core::keystore_select::has_passphrase(dir), Ok(true)),
        crate::network::lock_v2_live(),
        std::env::var_os(PASSPHRASE_FILE_ENV).as_deref(),
        std::env::var_os("CREDENTIALS_DIRECTORY").as_deref(),
        |path| path.exists(),
    )
}

/// The decision of [`vault_needs_passphrase_file`]: a vault profile while
/// Lock v2 is shut, with neither a passphrase file nor a systemd credential.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
fn needs_passphrase_file(
    vault: bool,
    lock_v2_live: bool,
    passphrase_file: Option<&std::ffi::OsStr>,
    credentials_dir: Option<&std::ffi::OsStr>,
    exists: impl Fn(&Path) -> bool,
) -> bool {
    use raven_core::keystore_vault::SYSTEMD_CREDENTIAL_NAME;
    if !vault || lock_v2_live {
        return false;
    }
    if passphrase_file.is_some_and(|file| !file.is_empty()) {
        return false;
    }
    match credentials_dir.filter(|dir| !dir.is_empty()) {
        Some(dir) => !exists(&Path::new(dir).join(SYSTEMD_CREDENTIAL_NAME)),
        None => true,
    }
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn vault_needs_passphrase_file(_dir: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use raven_core::ipc::IPC_VERSION;

    /// `events.wait` with `args`, through the engine's envelope (as an app
    /// calls it).
    fn events_wait(inner: &Inner, args: Value) -> Value {
        inner.handle(&json!({"v": 1, "op": "events.wait", "args": args}).to_string())
    }

    /// What Keep watch's pause waits for: a worker counts from the moment
    /// its spawn is announced until its turn ends; a spawn that failed
    /// counts no more.
    #[test]
    fn a_worker_counts_from_its_spawn_to_the_end_of_its_turn() {
        let workers = Workers::default();
        let none = Busy::default();
        let sends = |n| Busy {
            sends: n,
            others: 0,
        };
        assert_eq!(workers.busy(), none);
        workers.starting(Work::Send);
        assert_eq!(workers.busy(), sends(1));
        workers.not_started(Work::Send);
        assert_eq!(workers.busy(), none);
        workers.starting(Work::Send);
        std::thread::scope(|s| {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (end_tx, end_rx) = std::sync::mpsc::channel::<()>();
            let workers = &workers;
            let worker = s.spawn(move || {
                let _turn = workers.enter(Work::Send);
                entered_tx.send(()).unwrap();
                let _ = end_rx.recv();
            });
            entered_rx.recv().unwrap();
            // Spawned and at work: one, not two.
            assert_eq!(workers.busy(), sends(1));
            // A call under way counts beside it, as other work.
            {
                let _call = workers.call();
                assert_eq!(
                    workers.busy(),
                    Busy {
                        sends: 1,
                        others: 1
                    }
                );
            }
            assert_eq!(workers.busy(), sends(1));
            end_tx.send(()).unwrap();
            worker.join().unwrap();
        });
        assert_eq!(workers.busy(), none);
        // The pictures pass's spawn is its own: a send's end does not end it.
        workers.starting(Work::Pictures);
        workers.not_started(Work::Send);
        assert_eq!(
            workers.busy(),
            Busy {
                sends: 0,
                others: 1
            }
        );
        workers.not_started(Work::Pictures);
        assert!(workers.busy().none());
    }

    /// Keep watch's pause ends its waits once it is over (a resume or a
    /// newer pause came: the app's numbered trips) and then says nothing of
    /// work under way; one that waits out its budget says what was. A pause
    /// or a resume whose number is not above the last came late; the first
    /// number counts, whatever it is.
    #[test]
    fn a_pause_is_over_at_a_resume_or_a_newer_pause() {
        let mut w = WatcherState::default();
        assert!(!w.came_late(None));
        assert!(!w.came_late(Some(0)), "the first number counts");
        w.client_seq = Some(5);
        assert!(w.came_late(Some(5)) && w.came_late(Some(4)) && w.came_late(Some(0)));
        assert!(!w.came_late(Some(6)) && !w.came_late(None));

        let dir = tempfile::tempdir().unwrap();
        let inner = Inner::new(Err("no profile in this test".into()));
        // A send of this engine's is about to start: the pause waits for it.
        inner.workers.starting(Work::Send);
        let pause_on = |budget: Duration, seq: Option<u64>| {
            let inner = inner.clone();
            let dir = dir.path().to_path_buf();
            std::thread::spawn(move || {
                let began = Instant::now();
                let st = inner.pause_client(&dir, budget, seq);
                (st, began.elapsed())
            })
        };
        // (the pause's number, what comes next and its number): a resume or
        // a newer pause, numbered or not, as the app's numbers may be.
        for (seq, newer_pause, next) in [
            (Some(10), false, Some(11)),
            (Some(12), true, Some(13)),
            (Some(14), true, None),
            (None, false, None),
            (None, true, None),
        ] {
            let pause = pause_on(Duration::from_secs(5), seq);
            std::thread::sleep(Duration::from_millis(400));
            assert!(lock(&inner.watcher).client_paused, "{seq:?}");
            // The real resume, or a real newer pause (it waits on its own
            // for the send, and says so at the end of its budget).
            let newer = if newer_pause {
                Some(pause_on(Duration::from_millis(1_500), next))
            } else {
                assert!(inner.resume_client(next), "{seq:?}");
                None
            };
            let (st, took) = pause.join().unwrap();
            assert!(took < Duration::from_secs(2), "{seq:?}: {took:?}: {st}");
            assert!(st["note"].is_null(), "{seq:?}: {st}");
            assert!(st["stale"].is_null(), "{seq:?}: {st}");
            if let Some(newer) = newer {
                let (st, _) = newer.join().unwrap();
                assert!(
                    st["note"]
                        .as_str()
                        .is_some_and(|n| n.contains("still being sent")),
                    "{seq:?}: {st}"
                );
                assert!(lock(&inner.watcher).client_paused);
                assert!(inner.resume_client(None));
            }
            let w = lock(&inner.watcher);
            assert!(!w.client_paused && w.pause_until.is_none(), "{seq:?}");
        }
        // Nothing ends this one: it waits out its budget, and says so.
        let st = inner.pause_client(dir.path(), Duration::from_millis(300), Some(20));
        assert!(
            st["note"]
                .as_str()
                .is_some_and(|n| n.contains("still being sent")),
            "{st}"
        );
        // A late one changes nothing, a late resume neither.
        let st = inner.pause_client(dir.path(), Duration::from_millis(300), Some(19));
        assert_eq!(st["stale"], true, "{st}");
        assert!(!inner.resume_client(Some(20)));
        assert!(lock(&inner.watcher).client_paused);
        assert_eq!(lock(&inner.watcher).client_seq, Some(20));
        assert!(inner.resume_client(Some(21)));
        inner.workers.not_started(Work::Send);
        // This engine has no profile: the CLI's mark of the test's folder
        // ends by hand.
        bridge::resume_sends(dir.path());
    }

    /// Keep watch's pause waits for every call under way but itself and
    /// those that open no file of the profile: `profile.state` opens the
    /// profile, `privacy.unlock` writes a file and the resume's start reads
    /// the identity, so they count; a wait for events does not (it may last
    /// 25 s and touches only memory).
    #[test]
    fn the_pause_waits_for_each_call_but_those_that_open_no_file() {
        use crate::engine::counts_as_work;
        for op in [
            "profile.state",
            "privacy.unlock",
            "privacy.state",
            "node.resume",
            "node.status",
            "messages.send",
            "mail.check",
            "contacts.list",
            "no.such.op",
        ] {
            assert!(counts_as_work(op), "{op}");
        }
        for op in [
            "node.pause",
            "app.info",
            "events.poll",
            "events.wait",
            "verify.word_hint",
        ] {
            assert!(!counts_as_work(op), "{op}");
        }
        // As dispatched: a call counts from before it runs, so one answered
        // at once (the profile's state) counts as well; the pause does not.
        let inner = Inner::new(Err("no profile in this test".into()));
        let call = |op: &str| inner.handle(&json!({"v": 1, "op": op, "args": {}}).to_string());
        let before = inner.workers.calls();
        let _ = call("profile.state");
        assert_eq!(inner.workers.calls(), before + 1);
        let _ = call("app.info");
        let _ = call("node.pause");
        assert_eq!(inner.workers.calls(), before + 1);
        assert!(inner.workers.busy().none());
        // A wait for events is not work the pause waits for.
        let seq = inner.events.poll(0).seq;
        let waiter = {
            let inner = inner.clone();
            std::thread::spawn(move || {
                events_wait(&inner, json!({"after_seq": seq, "timeout_ms": 600}))
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(inner.workers.busy().none());
        waiter.join().unwrap();
    }

    /// Speed design M9: an app that waits for events learns of a receipt at
    /// once, not at its next poll (500 ms with a window open, 5 s in the
    /// tray): `events.wait` answers with it in under half that poll. The
    /// 250 ms bound is a thread wake and the answer's envelope with room for
    /// a loaded test runner; a wait the event does not wake answers only at
    /// its timeout (25 s here).
    #[test]
    fn events_wait_returns_within_250_ms_of_a_receipt() {
        let inner = Inner::new(Err("no profile in this test".into()));
        let seq = inner.events.poll(0).seq;
        let waiter = {
            let inner = inner.clone();
            std::thread::spawn(move || {
                let answer = events_wait(&inner, json!({"after_seq": seq, "timeout_ms": 25_000}));
                (answer, Instant::now())
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        let emitted = Instant::now();
        inner.emit(
            "receipt",
            json!({"id": "m1", "path": "Tor", "path_kind": "tor", "ms": 900}),
        );
        let (answer, answered) = waiter.join().unwrap();
        assert_eq!(answer["ok"], true, "{answer}");
        let events = answer["result"]["events"].as_array().unwrap();
        assert_eq!(events.len(), 1, "{answer}");
        assert_eq!(
            (&events[0]["kind"], &events[0]["id"]),
            (&json!("receipt"), &json!("m1"))
        );
        assert_eq!(answer["result"]["seq"], seq + 1);
        let late = answered.saturating_duration_since(emitted);
        assert!(
            late < Duration::from_millis(250),
            "answered {late:?} after the receipt"
        );
    }

    /// `events.wait` with nothing new answers no events once its timeout ran
    /// out (as `events.poll` would have); what is there already, and a lock,
    /// it answers at once; a wait longer than 25 s is refused.
    #[test]
    fn events_wait_times_out_empty() {
        let inner = Inner::new(Err("no profile in this test".into()));
        inner.emit("status_ok", json!({}));
        let seq = inner.events.poll(0).seq;
        let began = Instant::now();
        let answer = events_wait(&inner, json!({"after_seq": seq, "timeout_ms": 300}));
        let took = began.elapsed();
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(
            answer["result"],
            json!({"seq": seq, "events": [], "reset": false}),
            "{answer}"
        );
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(3),
            "{took:?}"
        );
        let at_once = |args: Value| {
            let began = Instant::now();
            let answer = events_wait(&inner, args);
            assert!(began.elapsed() < Duration::from_millis(200), "{answer}");
            answer
        };
        let there = at_once(json!({"after_seq": 0, "timeout_ms": 25_000}));
        assert_eq!(there["result"]["events"].as_array().map(Vec::len), Some(1));
        inner.events.set_locked(true);
        let locked = at_once(json!({"after_seq": seq, "timeout_ms": 25_000}));
        assert_eq!(locked["result"]["locked"], true, "{locked}");
        inner.events.set_locked(false);
        let reset = at_once(json!({"after_seq": seq, "timeout_ms": 25_000}));
        assert_eq!(reset["result"]["reset"], true, "{reset}");
        let refused = events_wait(&inner, json!({"after_seq": seq, "timeout_ms": 25_001}));
        assert_eq!(refused["error"]["code"], code::BAD_REQUEST, "{refused}");
    }

    #[test]
    fn with_lock_v2_live_a_vault_without_a_file_starts_locked_instead_of_refused() {
        use std::ffi::OsStr;
        let none = |_: &Path| false;
        // Lock v2 shut: raven-node could not unlock it, so no start.
        assert!(needs_passphrase_file(true, false, None, None, none));
        // Lock v2 live: raven-node starts it locked and `lock.unlock` opens
        // it (the iPhone app's vault, which never has a file).
        assert!(!needs_passphrase_file(true, true, None, None, none));
        // A file or a systemd credential unlocks it; a keychain profile
        // is never held back.
        assert!(!needs_passphrase_file(
            true,
            false,
            Some(OsStr::new("/k")),
            None,
            none
        ));
        assert!(!needs_passphrase_file(
            true,
            false,
            None,
            Some(OsStr::new("/c")),
            |_| true
        ));
        assert!(needs_passphrase_file(
            true,
            false,
            Some(OsStr::new("")),
            Some(OsStr::new("/c")),
            none
        ));
        assert!(!needs_passphrase_file(false, false, None, None, none));
    }

    fn status(
        pid: Option<u32>,
        caps: &[&str],
        listen: Option<&str>,
    ) -> Result<IpcResponse, String> {
        Ok(IpcResponse::Status {
            v: IPC_VERSION,
            bridge: false,
            store: false,
            relay: false,
            forward_pending: 0,
            capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
            p2p: None,
            pid,
            lan_listen: listen.map(str::to_owned),
            last_paths: Vec::new(),
            route_hints: None,
            unreachable: Vec::new(),
            egress: None,
            lan_listen_wanted: None,
            lan_bind_error: None,
            clock_skew: Vec::new(),
            unanswered: Vec::new(),
            at_rest: None,
            lan: None,
            security: None,
            nearby: None,
            learning: None,
            locked: None,
            updates: None,
            tor: None,
        })
    }

    fn read(status: &Result<IpcResponse, String>) -> Probe {
        probe_of_here(status, |_| None)
    }

    #[test]
    fn reach_follows_the_status_and_where_it_listens() {
        let p = read(&status(Some(42), &["lan_direct"], Some("0.0.0.0:7420")));
        assert_eq!((p.reach, p.pid), (Reach::Listening, Some(42)));
        assert_eq!(
            read(&status(None, &["lan_direct"], Some("127.0.0.1:5000"))).reach,
            Reach::LocalOnly
        );
        let send_only = read(&status(None, &["ipc"], Some("127.0.0.1:5000")));
        assert_eq!((send_only.reach, send_only.listen), (Reach::SendOnly, None));
        assert_eq!(send_only.not_receiving, None);
        assert_eq!(
            read(&Err("raven-node is not running; start it".into())).reach,
            Reach::NotRunning
        );
        assert_eq!(
            read(&Ok(IpcResponse::Pong { v: IPC_VERSION })).reach,
            Reach::NotAnswering
        );
    }

    /// cli.rs's `classify_node_reach` (CP.5, Phase 3): a listener bound to
    /// an address that has left this computer, a port another program has
    /// and `raven lan off` are not receiving, and say why; the first never
    /// offers its address (a card's `lan=` reads `listen`).
    #[test]
    fn a_listener_that_cannot_be_reached_is_not_receiving() {
        let bound = status(Some(7), &["lan_direct"], Some("192.0.2.10:7420"));
        let gone = probe_of_here(&bound, |_| Some(false));
        assert_eq!(
            (gone.reach, gone.not_receiving, gone.listen.as_deref()),
            (Reach::SendOnly, Some("addr_not_here"), None)
        );
        let here = probe_of_here(&bound, |_| Some(true));
        assert_eq!(
            (here.reach, here.listen.as_deref()),
            (Reach::Listening, Some("192.0.2.10:7420"))
        );
        // Every address bound, or one that can't be told: as before.
        let any = status(Some(7), &["lan_direct"], Some("0.0.0.0:7420"));
        assert_eq!(probe_of_here(&any, |_| Some(false)).reach, Reach::Listening);
        assert_eq!(probe_of_here(&bound, |_| None).reach, Reach::Listening);

        let mut busy = status(Some(7), &["ipc"], None);
        if let Ok(IpcResponse::Status {
            lan_listen_wanted,
            lan_bind_error,
            ..
        }) = &mut busy
        {
            *lan_listen_wanted = Some("0.0.0.0:7420".into());
            *lan_bind_error = Some(raven_core::ipc::LAN_BIND_IN_USE.into());
        }
        assert_eq!(read(&busy).not_receiving, Some("port_in_use"));

        let mut off = status(Some(7), &["ipc"], None);
        if let Ok(IpcResponse::Status { lan, .. }) = &mut off {
            *lan = Some(raven_core::ipc::LanStatus {
                mode: raven_core::ipc::LAN_MODE_OFF.into(),
                ..Default::default()
            });
        }
        let off = read(&off);
        assert_eq!(
            (off.reach, off.not_receiving),
            (Reach::SendOnly, Some("lan_off"))
        );
    }

    #[test]
    fn stop_rules_never_touch_a_login_service_or_a_stranger_on_windows() {
        assert_eq!(
            stop_plan(false, true, true, Some(5), Some(5)),
            StopPlan::Managed
        );
        assert_eq!(
            stop_plan(false, false, false, None, None),
            StopPlan::NotRunning
        );
        assert_eq!(
            stop_plan(false, false, true, Some(5), None),
            StopPlan::Terminate(5)
        );
        assert_eq!(
            stop_plan(true, false, true, Some(5), Some(5)),
            StopPlan::TaskKill(5)
        );
        assert_eq!(
            stop_plan(true, false, true, Some(5), Some(6)),
            StopPlan::Advise(Some(5))
        );
        assert_eq!(
            stop_plan(false, false, true, None, None),
            StopPlan::Advise(None)
        );
    }

    #[cfg(unix)]
    #[test]
    fn terminate_signals_one_process_only() {
        for pid in [0, u32::MAX, 1 << 31] {
            assert_eq!(
                terminate(pid).map_err(|e| e.kind()),
                Err(std::io::ErrorKind::InvalidInput),
                "{pid}"
            );
        }
    }
}

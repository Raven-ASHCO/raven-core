//! The engine's embedded node mode (docs/IOS.md): raven-node runs inside
//! the app's own process (raven-node's `embedded` host) instead of as a
//! program the engine starts.
//!
//! - **Chosen** at build time for iOS (the feature `embedded-node` is
//!   required there: an app may start no helper process) and at run time
//!   elsewhere with `RAVEN_NODE_MODE=embedded` (tests, and an app that wants
//!   it). Without the feature the engine starts the program, as before.
//! - **The same code paths.** The CLI's own start (ash's ext.rs, reached by
//!   `node.start`, a send, a retry) is pointed at the embedded node once
//!   ([`install`]), and every IPC request of this process goes to it in
//!   process (a socket pair: raven-core's `ipc::inproc`), so Status, the
//!   outbox, sends and the network ops read and do exactly what they do
//!   with the program.
//! - **What differs** is only what a process has and an app does not:
//!   `node.stop` stops the node in process (never a signal: its pid is the
//!   app's own), and the lifecycle ops `node.pause` (with `nearby: "keep"`,
//!   the background node that keeps Bluetooth nearby), `node.resume` and
//!   `mail.check`.

use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use ash_engine::engine as bridge;
use raven_node::embedded::{self as node, NodeConfig};

/// `RAVEN_NODE_MODE`: `embedded` runs the node in this process (any OS with
/// the feature), `process` or unset starts the program (not on iOS). On iOS
/// `external` (Keep watch, docs/IOS.md): the node runs in another program
/// of the app, its tunnel, and this engine is its client over the profile's
/// socket file, as a desktop app is the program's; it never starts or stops
/// that node itself (`node::node_elsewhere`).
pub const NODE_MODE_ENV: &str = "RAVEN_NODE_MODE";

/// `RAVEN_NODE_SERVES_SOCKET=1`: the node this engine runs in process
/// answers on the profile's socket file too (Keep watch: the engine in the
/// app's tunnel, whose node the app's own engine is a client of).
pub const SERVES_SOCKET_ENV: &str = "RAVEN_NODE_SERVES_SOCKET";

/// Whether this engine runs its node embedded: on iOS unless
/// [`NODE_MODE_ENV`] says `external`, elsewhere when it says `embedded`.
/// Read once per process.
pub(crate) fn mode_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        mode_from(
            cfg!(target_os = "ios"),
            std::env::var(NODE_MODE_ENV).ok().as_deref(),
        )
    })
}

/// [`mode_on`]'s rule, for `ios` and the variable's value.
fn mode_from(ios: bool, value: Option<&str>) -> bool {
    let value = value.map(str::trim);
    if ios {
        value != Some("external")
    } else {
        value == Some("embedded")
    }
}

/// [`SERVES_SOCKET_ENV`] is `1`. Read once per process.
pub(crate) fn serves_socket() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var(SERVES_SOCKET_ENV).is_ok_and(|v| v.trim() == "1"))
}

/// The hook the CLI's start calls in this process.
struct Embedded;

impl bridge::EmbeddedNode for Embedded {
    fn running(&self, data_dir: &Path) -> bool {
        node::running_for(data_dir)
    }

    fn start(&self, data_dir: &Path, listen: &str) -> Result<(), String> {
        node::start(&config(data_dir, listen))
    }
}

static EMBEDDED: Embedded = Embedded;

/// Points this process at the embedded node, once: the CLI's starts go to
/// it, and IPC connects in process only (no socket file is ever tried).
pub(crate) fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        raven_core::ipc::inproc::set_embedded_only();
        bridge::set_embedded_node(&EMBEDDED);
        // The send path's notes into the node's log (D1 b).
        bridge::set_send_note_sink(node::send_note);
    });
}

/// The node for `data_dir`, listening on `listen` (and on the profile's
/// socket file when [`SERVES_SOCKET_ENV`] says so).
pub(crate) fn config(data_dir: &Path, listen: &str) -> NodeConfig {
    let mut config = NodeConfig::new(data_dir, listen);
    config.socket_file = serves_socket();
    config
}

/// `node.stop` in process: `true` when one was running.
pub(crate) fn stop() -> bool {
    node::stop(Duration::from_secs(8))
}

pub(crate) fn pause(data_dir: &Path) -> bool {
    KEPT_NEARBY.store(false, std::sync::atomic::Ordering::Relaxed);
    node::pause(data_dir)
}

/// The last pause kept Bluetooth nearby running (`node.pause {nearby:
/// "keep"}`, Task 2 Phase B).
static KEPT_NEARBY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `node.pause {nearby: "keep"}`: the full node stops and the background
/// node (Bluetooth nearby kept) starts; `Ok(was_running)`.
pub(crate) fn pause_keeping_nearby(data_dir: &Path, listen: &str) -> Result<bool, String> {
    let kept = node::pause_keeping_nearby(&config(data_dir, listen));
    KEPT_NEARBY.store(kept.is_ok(), std::sync::atomic::Ordering::Relaxed);
    kept
}

/// Whether the last `node.pause` kept Bluetooth nearby.
pub(crate) fn kept_nearby() -> bool {
    KEPT_NEARBY.load(std::sync::atomic::Ordering::Relaxed)
}

/// The app's Bluetooth permission (iOS), read without a prompt.
pub(crate) fn nearby_permission() -> Option<&'static str> {
    node::nearby_permission()
}

/// The app reported the network it uses (`network.path`): the node looks
/// at it now.
pub(crate) fn network_reported() {
    node::network_reported();
}

/// The pause ends; the caller starts the node (through the CLI's start).
/// The background node (Bluetooth kept) stops first, so that start is the
/// full node's.
pub(crate) fn end_pause() {
    if node::status().state == node::State::Background {
        node::stop(Duration::from_secs(8));
    }
    node::end_pause()
}

/// `lock.now` with no node running here (Lock v2): the lock is held in this
/// process and the next start is locked. `Ok(false)`: the gate is shut.
pub(crate) fn lock_while_stopped(data_dir: &Path) -> Result<bool, String> {
    node::lock_while_stopped(data_dir)
}

/// Lock v2 as this process holds it while no node runs for `data_dir`
/// (`None`: a node runs, it says itself, or the gate is shut).
pub(crate) fn held_while_stopped(data_dir: &Path) -> Option<bool> {
    if node::running_for(data_dir) {
        return None;
    }
    node::held_locked(data_dir)
}

pub(crate) fn state_word() -> &'static str {
    node::status().state.word()
}

/// The whole node (not a mail check's small one, not the background one)
/// runs for `data_dir` in this process.
pub(crate) fn full_node_runs_for(data_dir: &Path) -> bool {
    node::status().state == node::State::Running && node::running_for(data_dir)
}

/// `node.pause` holds `data_dir` and no node runs for it (the background
/// node that keeps Bluetooth nearby takes sends: not paused for them).
pub(crate) fn paused_for(data_dir: &Path) -> bool {
    node::status().state == node::State::Paused && node::paused_for(data_dir)
}

pub(crate) fn check_mail(
    data_dir: &Path,
    listen: &str,
    budget: Duration,
) -> Result<node::MailCheck, String> {
    node::check_mail(&config(data_dir, listen), budget)
}

/// [`check_mail`] on a node that already runs; `None` (nothing done) when
/// none runs.
pub(crate) fn check_mail_if_running(
    data_dir: &Path,
    listen: &str,
    budget: Duration,
) -> Result<Option<node::MailCheck>, String> {
    node::check_mail_if_running(&config(data_dir, listen), budget)
}

pub(crate) use node::MAIL_CHECK_MAX_BUDGET;

#[cfg(test)]
mod tests {
    use super::mode_from;

    /// iOS runs the node in the app unless Keep watch's tunnel runs it
    /// (`external`); elsewhere the program, unless `embedded` is asked for.
    #[test]
    fn the_node_mode_follows_the_os_and_the_variable() {
        for value in [
            None,
            Some(""),
            Some("embedded"),
            Some("process"),
            Some(" x "),
        ] {
            assert!(mode_from(true, value), "{value:?}");
        }
        assert!(!mode_from(true, Some("external")));
        assert!(!mode_from(true, Some(" external\n")));
        assert!(mode_from(false, Some("embedded")));
        assert!(mode_from(false, Some(" embedded ")));
        for value in [None, Some(""), Some("process"), Some("external")] {
            assert!(!mode_from(false, value), "{value:?}");
        }
    }
}
